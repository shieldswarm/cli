package version

import (
	"fmt"
	"runtime/debug"
	"strings"
)

// These variables are populated at build time via -ldflags.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

func init() {
	info, ok := debug.ReadBuildInfo()
	if ok {
		applyBuildInfo(info)
	}
	Version = normalizeVersion(Version)
}

func applyBuildInfo(info *debug.BuildInfo) {
	if info == nil {
		return
	}
	if Version == "dev" && info.Main.Version != "" && info.Main.Version != "(devel)" {
		Version = info.Main.Version
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			if Commit == "none" && s.Value != "" {
				Commit = s.Value
			}
		case "vcs.time":
			if Date == "unknown" && s.Value != "" {
				Date = s.Value
			}
		}
	}
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 1 && v[0] == 'v' && v[1] >= '0' && v[1] <= '9' {
		return v[1:]
	}
	return v
}

// UserAgent returns a low-cardinality User-Agent header value for HTTP requests.
func UserAgent() string {
	return "shieldswarm-cli/" + Version
}

// String formats build metadata for human-readable output.
func String() string {
	return fmt.Sprintf("shieldswarm %s (commit %s, built %s)", Version, Commit, Date)
}
