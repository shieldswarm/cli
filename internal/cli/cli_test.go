package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shieldswarm/cli/internal/api"
)

const testWorkspace = "11111111-1111-4111-8111-111111111111"

func startTestStack(t *testing.T, capabilities []string) (controlPlaneURL string, capturedUpload *api.UploadSBOMRequest) {
	t.Helper()
	var upload api.UploadSBOMRequest

	regional := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/shieldswarm.integration.v1.IntegrationService/UploadProspectorSbom":
			if err := json.NewDecoder(r.Body).Decode(&upload); err != nil {
				t.Fatalf("decode upload: %v", err)
			}
			_, _ = w.Write([]byte(`{
				"upload": {
					"sbom": {
						"id": "sbom-001",
						"subject": {"kind": "repository", "key": "github.com/acme/api"},
						"gitSha": "0123456789abcdef0123456789abcdef01234567",
						"format": "cyclonedx",
						"specVersion": "1.6",
						"components": "12",
						"unidentifiedComponents": "0",
						"current": true,
						"hostnames": ["api.acme.example"]
					},
					"openFindings": "1"
				}
			}`))
		case "/shieldswarm.integration.v1.IntegrationService/ListProspectorSboms":
			_, _ = w.Write([]byte(`{
				"page": {
					"items": [{
						"id": "sbom-001",
						"subject": {"kind": "repository", "key": "github.com/acme/api"},
						"format": "cyclonedx",
						"specVersion": "1.6",
						"components": "12",
						"current": true,
						"hostnames": ["api.acme.example"]
					}]
				}
			}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(regional.Close)

	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"bootstrap": map[string]any{
				"contractVersion": "2026-08-25",
				"apiOrigin":       regional.URL,
				"accessToken":     "super-secret-regional-jwt",
				"expiresAt":       "2026-12-14T18:00:00Z",
				"capabilities":    capabilities,
			},
		})
	}))
	t.Cleanup(controlPlane.Close)

	return controlPlane.URL, &upload
}

func TestAuthStatusNeverPrintsSecrets(t *testing.T) {
	controlURL, _ := startTestStack(t, []string{"sboms.read", "sboms.write"})
	var out, errOut bytes.Buffer

	code := Run(context.Background(), []string{
		"--api-url", controlURL,
		"--workspace", testWorkspace,
		"--output", "json",
		"auth", "status",
	}, Deps{
		Out:    &out,
		ErrOut: &errOut,
		Getenv: func(k string) string {
			if k == "SHIELDSWARM_API_KEY" {
				return "ssw_sa_super_secret_key"
			}
			return ""
		},
	})
	if code != ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, errOut.String())
	}
	combined := out.String() + errOut.String()
	if strings.Contains(combined, "super-secret-regional-jwt") || strings.Contains(combined, "ssw_sa_super_secret_key") {
		t.Fatalf("secret leaked in output: %s", combined)
	}
	if !strings.Contains(out.String(), `"sboms.write"`) {
		t.Fatalf("expected capabilities in output: %s", out.String())
	}
}

func TestSBOMUploadAutoDetectsGitHubActionsAndCompresses(t *testing.T) {
	controlURL, captured := startTestStack(t, []string{"sboms.read", "sboms.write"})
	sbomFile := filepath.Join(t.TempDir(), "sbom.cdx.json")
	if err := os.WriteFile(sbomFile, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	env := map[string]string{
		"SHIELDSWARM_API_KEY":   "ssw_sa_test",
		"SHIELDSWARM_WORKSPACE": testWorkspace,
		"GITHUB_ACTIONS":        "true",
		"GITHUB_REPOSITORY":     "Acme/API",
		"GITHUB_SHA":            "0123456789abcdef0123456789abcdef01234567",
	}
	code := Run(context.Background(), []string{
		"--api-url", controlURL,
		"sbom", "upload",
		"--file", sbomFile,
		"--endpoint", "api.acme.example/auth",
	}, Deps{
		Out:    &out,
		ErrOut: &errOut,
		Getenv: func(k string) string { return env[k] },
	})
	if code != ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, errOut.String())
	}
	if len(captured.Hostnames) != 1 || captured.Hostnames[0] != "api.acme.example/auth" {
		t.Fatalf("unexpected captured endpoints: %v", captured.Hostnames)
	}
	if captured.Subject.Kind != "repository" || captured.Subject.Key != "github.com/acme/api" {
		t.Fatalf("unexpected captured subject: %+v", captured.Subject)
	}
	if captured.GitSHA != "0123456789abcdef0123456789abcdef01234567" {
		t.Fatalf("unexpected captured git sha: %q", captured.GitSHA)
	}
	if len(captured.Document) < 2 || captured.Document[0] != 0x1f || captured.Document[1] != 0x8b {
		t.Fatalf("expected auto-gzipped document bytes")
	}
	if !strings.Contains(out.String(), "Uploaded SBOM sbom-001") {
		t.Fatalf("unexpected stdout: %s", out.String())
	}
}

func TestSBOMUploadFailsClearlyWithoutCapability(t *testing.T) {
	controlURL, _ := startTestStack(t, []string{"sboms.read"})
	var out, errOut bytes.Buffer

	code := Run(context.Background(), []string{
		"--api-url", controlURL,
		"--workspace", testWorkspace,
		"sbom", "upload",
		"--file", "-",
		"--subject", "github.com/acme/api",
		"--endpoint", "api.acme.example",
	}, Deps{
		In:     strings.NewReader(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`),
		Out:    &out,
		ErrOut: &errOut,
		Getenv: func(k string) string {
			if k == "SHIELDSWARM_API_KEY" {
				return "ssw_sa_test"
			}
			return ""
		},
	})
	if code != ExitError {
		t.Fatalf("exit code = %d, want %d", code, ExitError)
	}
	if !strings.Contains(errOut.String(), "sboms.write") {
		t.Fatalf("expected missing capability error, got: %s", errOut.String())
	}
}

func TestSBOMListRendersTable(t *testing.T) {
	controlURL, _ := startTestStack(t, []string{"sboms.read"})
	var out, errOut bytes.Buffer

	code := Run(context.Background(), []string{
		"--api-url", controlURL,
		"--workspace", testWorkspace,
		"sbom", "list",
	}, Deps{
		Out:    &out,
		ErrOut: &errOut,
		Getenv: func(k string) string {
			if k == "SHIELDSWARM_API_KEY" {
				return "ssw_sa_test"
			}
			return ""
		},
	})
	if code != ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "sbom-001") || !strings.Contains(out.String(), "github.com/acme/api") {
		t.Fatalf("unexpected table output:\n%s", out.String())
	}
}

func TestUsageErrorReturnsExitCode2(t *testing.T) {
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"sbom", "upload"}, Deps{
		Out:    &out,
		ErrOut: &errOut,
		Getenv: func(string) string { return "" },
	})
	if code != ExitUsage {
		t.Fatalf("exit code = %d, want %d (stderr: %s)", code, ExitUsage, errOut.String())
	}
}
