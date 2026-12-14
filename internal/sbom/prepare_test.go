package sbom

import (
	"bytes"
	"compress/gzip"
	"io"
	"slices"
	"testing"
)

func TestPrepareDocumentCompressesJSON(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","name":"lib","version":"1.0.0","purl":"pkg:npm/lib@1.0.0"}]}`)
	prepared, err := PrepareDocument(raw)
	if err != nil {
		t.Fatalf("PrepareDocument() = %v", err)
	}
	if !prepared.Compressed || prepared.AlreadyGzipped {
		t.Fatalf("unexpected flags: %+v", prepared)
	}
	gz, err := gzip.NewReader(bytes.NewReader(prepared.Data))
	if err != nil {
		t.Fatalf("gzip.NewReader() = %v", err)
	}
	defer gz.Close()
	roundTrip, err := io.ReadAll(gz)
	if err != nil {
		t.Fatalf("read gzip: %v", err)
	}
	if !bytes.Equal(roundTrip, raw) {
		t.Fatalf("round-trip mismatch")
	}
}

func TestPrepareDocumentPassesThroughGzip(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write([]byte(`{"bomFormat":"CycloneDX"}`))
	_ = gz.Close()

	prepared, err := PrepareDocument(buf.Bytes())
	if err != nil {
		t.Fatalf("PrepareDocument() = %v", err)
	}
	if !prepared.AlreadyGzipped || !bytes.Equal(prepared.Data, buf.Bytes()) {
		t.Fatalf("expected passthrough gzip bytes")
	}
}

func TestPrepareDocumentRejectsInvalidOrEmpty(t *testing.T) {
	if _, err := PrepareDocument(nil); err == nil {
		t.Fatal("expected error for empty input")
	}
	if _, err := PrepareDocument([]byte("<xml>not json</xml>")); err == nil {
		t.Fatal("expected error for non-JSON input")
	}
}

func TestNormalizeHelpers(t *testing.T) {
	kind, key, err := NormalizeSubject("", "GitHub.com/Acme/API")
	if err != nil || kind != "repository" || key != "github.com/acme/api" {
		t.Fatalf("NormalizeSubject = %q, %q, %v", kind, key, err)
	}
	if _, _, err := NormalizeSubject("invalid", "github.com/acme/api"); err == nil {
		t.Fatal("expected error for invalid subject kind")
	}
	if _, _, err := NormalizeSubject("repository", "github.com/acme/api:latest"); err == nil {
		t.Fatal("expected error for tagged subject key")
	}

	hosts, err := NormalizeHostnames([]string{"API.Example.com., app.example.com", "api.example.com"})
	if err != nil || !slices.Equal(hosts, []string{"api.example.com", "app.example.com"}) {
		t.Fatalf("NormalizeHostnames = %v, %v", hosts, err)
	}
	if _, err := NormalizeHostnames(nil); err == nil {
		t.Fatal("expected error for missing hostnames")
	}

	reqID, err := NormalizeRequestID("")
	if err != nil || len(reqID) != 36 {
		t.Fatalf("NormalizeRequestID(\"\") = %q, %v", reqID, err)
	}
	if _, err := NormalizeRequestID("bad"); err == nil {
		t.Fatal("expected error for invalid request id")
	}
}
