package ci

import (
	"net/url"
	"strings"
)

// Metadata holds repository and commit context inferred from a CI environment.
type Metadata struct {
	Provider   string
	SubjectKey string
	GitSHA     string
}

// Detect infers repository subject and commit SHA from standard GitHub Actions
// or GitLab CI environment variables.
func Detect(getenv func(string) string) Metadata {
	if getenv == nil {
		return Metadata{}
	}
	if strings.EqualFold(strings.TrimSpace(getenv("GITHUB_ACTIONS")), "true") {
		repo := strings.Trim(strings.TrimSpace(getenv("GITHUB_REPOSITORY")), "/")
		host := hostFromURL(getenv("GITHUB_SERVER_URL"), "github.com")
		var key string
		if repo != "" {
			key = strings.ToLower(host + "/" + repo)
		}
		return Metadata{
			Provider:   "github-actions",
			SubjectKey: key,
			GitSHA:     strings.ToLower(strings.TrimSpace(getenv("GITHUB_SHA"))),
		}
	}
	if strings.EqualFold(strings.TrimSpace(getenv("GITLAB_CI")), "true") {
		project := strings.Trim(strings.TrimSpace(getenv("CI_PROJECT_PATH")), "/")
		host := strings.TrimSpace(getenv("CI_SERVER_HOST"))
		if host == "" {
			host = hostFromURL(getenv("CI_SERVER_URL"), "gitlab.com")
		}
		var key string
		if project != "" {
			key = strings.ToLower(host + "/" + project)
		}
		return Metadata{
			Provider:   "gitlab-ci",
			SubjectKey: key,
			GitSHA:     strings.ToLower(strings.TrimSpace(getenv("CI_COMMIT_SHA"))),
		}
	}
	return Metadata{}
}

func hostFromURL(raw, fallback string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fallback
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return fallback
	}
	return strings.ToLower(u.Host)
}
