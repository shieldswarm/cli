package version

import "fmt"

// These variables are populated at build time via -ldflags.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// UserAgent returns a low-cardinality User-Agent header value for HTTP requests.
func UserAgent() string {
	return "shieldswarm-cli/" + Version
}

// String formats build metadata for human-readable output.
func String() string {
	return fmt.Sprintf("shieldswarm %s (commit %s, built %s)", Version, Commit, Date)
}
