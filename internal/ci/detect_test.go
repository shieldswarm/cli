package ci

import "testing"

func mapEnv(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestDetectGitHubActions(t *testing.T) {
	meta := Detect(mapEnv(map[string]string{
		"GITHUB_ACTIONS":    "true",
		"GITHUB_SERVER_URL": "https://github.enterprise.example",
		"GITHUB_REPOSITORY": "Acme/Payments-API",
		"GITHUB_SHA":        "0123456789ABCDEF0123456789abcdef01234567",
	}))
	if meta.Provider != "github-actions" {
		t.Fatalf("Provider = %q", meta.Provider)
	}
	if meta.SubjectKey != "github.enterprise.example/acme/payments-api" {
		t.Fatalf("SubjectKey = %q", meta.SubjectKey)
	}
	if meta.GitSHA != "0123456789abcdef0123456789abcdef01234567" {
		t.Fatalf("GitSHA = %q", meta.GitSHA)
	}
}

func TestDetectGitLabCI(t *testing.T) {
	meta := Detect(mapEnv(map[string]string{
		"GITLAB_CI":       "true",
		"CI_SERVER_HOST":  "gitlab.acme.example",
		"CI_PROJECT_PATH": "Platform/Core/API",
		"CI_COMMIT_SHA":   "abcdef0123456789abcdef0123456789abcdef01",
	}))
	if meta.Provider != "gitlab-ci" {
		t.Fatalf("Provider = %q", meta.Provider)
	}
	if meta.SubjectKey != "gitlab.acme.example/platform/core/api" {
		t.Fatalf("SubjectKey = %q", meta.SubjectKey)
	}
	if meta.GitSHA != "abcdef0123456789abcdef0123456789abcdef01" {
		t.Fatalf("GitSHA = %q", meta.GitSHA)
	}
}

func TestDetectOutsideCI(t *testing.T) {
	meta := Detect(mapEnv(map[string]string{}))
	if meta != (Metadata{}) {
		t.Fatalf("expected empty metadata, got %+v", meta)
	}
}
