package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testWorkspaceUUID = "11111111-1111-4111-8111-111111111111"

func TestNormalizeWorkspace(t *testing.T) {
	got, err := NormalizeWorkspace(strings.ToUpper(testWorkspaceUUID))
	if err != nil || got != "workspaces/"+testWorkspaceUUID {
		t.Fatalf("NormalizeWorkspace(bare) = %q, %v", got, err)
	}
	got, err = NormalizeWorkspace("workspaces/" + testWorkspaceUUID)
	if err != nil || got != "workspaces/"+testWorkspaceUUID {
		t.Fatalf("NormalizeWorkspace(resource) = %q, %v", got, err)
	}
	if _, err := NormalizeWorkspace("not-a-uuid"); err == nil {
		t.Fatal("expected error for invalid workspace")
	}
}

func TestExchangeAndUploadSBOMWithRetry(t *testing.T) {
	var uploadAttempts atomic.Int32
	var seenRequestIDs []string

	regional := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != uploadProspectorSBOMProcedure {
			t.Errorf("unexpected regional path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer regional-jwt" {
			t.Errorf("unexpected regional auth header: %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("Connect-Protocol-Version") != "1" {
			t.Errorf("missing Connect-Protocol-Version header")
		}
		var body UploadSBOMRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatalf("decode upload request: %v", err)
		}
		seenRequestIDs = append(seenRequestIDs, body.RequestID)

		if uploadAttempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":"unavailable","message":"temporarily unavailable"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"upload": {
				"sbom": {
					"id": "sbom-123",
					"subject": {"kind": "repository", "key": "github.com/acme/api"},
					"gitSha": "0123456789abcdef0123456789abcdef01234567",
					"format": "cyclonedx",
					"specVersion": "1.6",
					"components": "42",
					"unidentifiedComponents": "2",
					"current": true,
					"hostnames": ["api.acme.example"]
				},
				"openFindings": "3"
			}
		}`))
	}))
	defer regional.Close()

	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != exchangeAPIKeyProcedure {
			t.Errorf("unexpected control-plane path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer ssw_sa_secret" {
			t.Errorf("unexpected control-plane auth header: %q", r.Header.Get("Authorization"))
		}
		var req struct {
			Workspace string `json:"workspace"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode exchange request: %v", err)
		}
		if req.Workspace != "workspaces/"+testWorkspaceUUID {
			t.Errorf("workspace = %q", req.Workspace)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"bootstrap": map[string]any{
				"contractVersion": "2026-08-25",
				"apiOrigin":       regional.URL,
				"accessToken":     "regional-jwt",
				"expiresAt":       "2026-12-14T18:00:00Z",
				"capabilities":    []string{"sboms.read", "sboms.write"},
			},
		})
	}))
	defer controlPlane.Close()

	client, err := NewClient(controlPlane.URL,
		WithRetryBackoff(func(int) time.Duration { return time.Millisecond }),
	)
	if err != nil {
		t.Fatal(err)
	}

	bootstrap, err := client.ExchangeAPIKey(context.Background(), testWorkspaceUUID, "ssw_sa_secret")
	if err != nil {
		t.Fatalf("ExchangeAPIKey() = %v", err)
	}
	if bootstrap.APIOrigin != regional.URL || bootstrap.AccessToken != "regional-jwt" {
		t.Fatalf("unexpected bootstrap: %+v", bootstrap)
	}

	result, err := client.UploadSBOM(context.Background(), bootstrap, UploadSBOMRequest{
		RequestID: "22222222-2222-4222-8222-222222222222",
		Subject:   SBOMSubject{Kind: "repository", Key: "github.com/acme/api"},
		GitSHA:    "0123456789abcdef0123456789abcdef01234567",
		Document:  []byte(`{"bomFormat":"CycloneDX"}`),
		Hostnames: []string{"api.acme.example"},
	})
	if err != nil {
		t.Fatalf("UploadSBOM() = %v", err)
	}
	if uploadAttempts.Load() != 2 {
		t.Fatalf("expected 2 upload attempts, got %d", uploadAttempts.Load())
	}
	if len(seenRequestIDs) != 2 || seenRequestIDs[0] != seenRequestIDs[1] {
		t.Fatalf("expected identical request_id across retry, got %v", seenRequestIDs)
	}
	if result.SBOM.ID != "sbom-123" || result.SBOM.Components != 42 || result.SBOM.UnidentifiedComponents != 2 || result.OpenFindings != 3 {
		t.Fatalf("unexpected upload result: %+v", result)
	}
}

func TestStructuredProblemErrorDoesNotRetryNonRetryable(t *testing.T) {
	var attempts atomic.Int32
	regional := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.Header().Set("X-ShieldSwarm-Error", `{"version":1,"code":"PS_SBOM_DOCUMENT_EMPTY","message":"No packages with a package URL.","remediation":"Generate with Syft or Trivy.","retryable":false,"reference":"ref-abc"}`)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":"invalid_argument","message":"invalid sbom"}`))
	}))
	defer regional.Close()

	client, err := NewClient(regional.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.UploadSBOM(context.Background(), Bootstrap{APIOrigin: regional.URL, AccessToken: "tok"}, UploadSBOMRequest{
		RequestID: "22222222-2222-4222-8222-222222222222",
		Subject:   SBOMSubject{Kind: "repository", Key: "github.com/acme/api"},
		Document:  []byte("{}"),
		Hostnames: []string{"api.acme.example"},
	})
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected APIError, got %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("non-retryable error was retried %d times", attempts.Load())
	}
	if !strings.Contains(apiErr.Error(), "PS_SBOM_DOCUMENT_EMPTY") || !strings.Contains(apiErr.Error(), "Syft or Trivy") || !strings.Contains(apiErr.Error(), "ref-abc") {
		t.Fatalf("unexpected formatted error: %s", apiErr.Error())
	}
}

func TestClientRefusesRedirectsToProtectCredentials(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	client, err := NewClient(redirector.URL, WithMaxAttempts(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExchangeAPIKey(context.Background(), testWorkspaceUUID, "ssw_sa_secret"); err == nil {
		t.Fatal("expected redirect to fail")
	}
	if leaked.Load() {
		t.Fatal("authorization header leaked to redirect target")
	}
}
