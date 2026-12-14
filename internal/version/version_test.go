package version

import (
	"runtime/debug"
	"testing"
)

func TestApplyBuildInfoFallback(t *testing.T) {
	origVersion, origCommit, origDate := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = origVersion, origCommit, origDate
	})

	Version, Commit, Date = "dev", "none", "unknown"
	applyBuildInfo(&debug.BuildInfo{
		Main: debug.Module{Version: "v0.2.3"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "abc1234"},
			{Key: "vcs.time", Value: "2026-12-14T19:00:00Z"},
		},
	})
	Version = normalizeVersion(Version)

	if Version != "0.2.3" {
		t.Fatalf("Version = %q, want %q", Version, "0.2.3")
	}
	if Commit != "abc1234" {
		t.Fatalf("Commit = %q, want %q", Commit, "abc1234")
	}
	if Date != "2026-12-14T19:00:00Z" {
		t.Fatalf("Date = %q, want %q", Date, "2026-12-14T19:00:00Z")
	}
}

func TestApplyBuildInfoPreservesLdflags(t *testing.T) {
	origVersion, origCommit, origDate := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = origVersion, origCommit, origDate
	})

	Version, Commit, Date = "v1.0.0", "deadbeef", "2026-01-01T00:00:00Z"
	applyBuildInfo(&debug.BuildInfo{
		Main: debug.Module{Version: "v9.9.9"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "other"},
			{Key: "vcs.time", Value: "2099-01-01T00:00:00Z"},
		},
	})
	Version = normalizeVersion(Version)

	if Version != "1.0.0" {
		t.Fatalf("Version = %q, want %q", Version, "1.0.0")
	}
	if Commit != "deadbeef" {
		t.Fatalf("Commit = %q, want %q", Commit, "deadbeef")
	}
	if Date != "2026-01-01T00:00:00Z" {
		t.Fatalf("Date = %q, want %q", Date, "2026-01-01T00:00:00Z")
	}
}

func TestApplyBuildInfoIgnoresDevel(t *testing.T) {
	origVersion, origCommit, origDate := Version, Commit, Date
	t.Cleanup(func() {
		Version, Commit, Date = origVersion, origCommit, origDate
	})

	Version, Commit, Date = "dev", "none", "unknown"
	applyBuildInfo(&debug.BuildInfo{
		Main: debug.Module{Version: "(devel)"},
	})
	Version = normalizeVersion(Version)

	if Version != "dev" {
		t.Fatalf("Version = %q, want %q", Version, "dev")
	}
}

func TestNormalizeVersion(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"v0.1.0", "0.1.0"},
		{"0.1.0", "0.1.0"},
		{"v1.2.3-rc.1", "1.2.3-rc.1"},
		{"dev", "dev"},
		{"vendor", "vendor"},
	}
	for _, tc := range cases {
		if got := normalizeVersion(tc.in); got != tc.want {
			t.Errorf("normalizeVersion(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
