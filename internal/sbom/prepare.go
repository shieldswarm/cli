package sbom

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
)

const (
	// MaxWireBytes matches Regional's maximum SBOM payload size as sent.
	MaxWireBytes = 3_000_000
	// MaxRawBytes matches Prospector's 64 MiB decompressed document limit.
	MaxRawBytes = 64 << 20
	// MaxEndpoints matches Regional's per-upload endpoint limit.
	MaxEndpoints = 20
)

var (
	subjectKeyPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?(/[a-z0-9_][a-z0-9._-]*)+$`)
	gitSHAPattern     = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})?$`)
	uuidPattern       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// PreparedDocument holds the wire-ready SBOM payload and sizing metadata.
type PreparedDocument struct {
	Data           []byte
	OriginalSize   int
	WireSize       int
	Compressed     bool
	AlreadyGzipped bool
}

// ReadAndPrepare reads an SBOM from path (or stdin when path is "-") and
// prepares it for upload, automatically gzip-compressing uncompressed JSON.
func ReadAndPrepare(path string, stdin io.Reader) (PreparedDocument, error) {
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(io.LimitReader(stdin, MaxRawBytes+1))
	} else {
		f, openErr := os.Open(path)
		if openErr != nil {
			return PreparedDocument{}, fmt.Errorf("open SBOM file: %w", openErr)
		}
		defer f.Close()
		raw, err = io.ReadAll(io.LimitReader(f, MaxRawBytes+1))
	}
	if err != nil {
		return PreparedDocument{}, fmt.Errorf("read SBOM: %w", err)
	}
	return PrepareDocument(raw)
}

// PrepareDocument validates size/format and gzip-compresses uncompressed JSON
// documents so they stay comfortably within MaxWireBytes.
func PrepareDocument(raw []byte) (PreparedDocument, error) {
	if len(raw) == 0 {
		return PreparedDocument{}, errors.New("SBOM document is empty")
	}
	if len(raw) > MaxRawBytes {
		return PreparedDocument{}, fmt.Errorf("SBOM document exceeds the %d-byte maximum size", MaxRawBytes)
	}

	if isGzip(raw) {
		if len(raw) > MaxWireBytes {
			return PreparedDocument{}, fmt.Errorf("compressed SBOM is %d bytes, exceeding the %d-byte upload limit", len(raw), MaxWireBytes)
		}
		return PreparedDocument{
			Data:           raw,
			OriginalSize:   len(raw),
			WireSize:       len(raw),
			Compressed:     true,
			AlreadyGzipped: true,
		}, nil
	}

	if !json.Valid(raw) {
		return PreparedDocument{}, errors.New("SBOM must be valid CycloneDX JSON (1.4-1.7) or SPDX JSON (2.2-2.3), optionally gzip-compressed")
	}

	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.DefaultCompression)
	if err != nil {
		return PreparedDocument{}, fmt.Errorf("create gzip writer: %w", err)
	}
	if _, err := gz.Write(raw); err != nil {
		return PreparedDocument{}, fmt.Errorf("compress SBOM: %w", err)
	}
	if err := gz.Close(); err != nil {
		return PreparedDocument{}, fmt.Errorf("finalize gzip stream: %w", err)
	}
	compressed := buf.Bytes()
	if len(compressed) > MaxWireBytes {
		return PreparedDocument{}, fmt.Errorf("compressed SBOM is %d bytes (from %d bytes), exceeding the %d-byte upload limit", len(compressed), len(raw), MaxWireBytes)
	}
	return PreparedDocument{
		Data:         compressed,
		OriginalSize: len(raw),
		WireSize:     len(compressed),
		Compressed:   true,
	}, nil
}

func isGzip(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

// NormalizeSubject validates and normalizes a subject kind and key.
func NormalizeSubject(kind, key string) (string, string, error) {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k == "" {
		k = "repository"
	}
	if k != "repository" && k != "image" {
		return "", "", fmt.Errorf("invalid subject-kind %q: must be \"repository\" or \"image\"", kind)
	}
	v := strings.ToLower(strings.TrimSpace(key))
	if v == "" {
		return "", "", errors.New("subject is required (pass --subject, e.g. github.com/acme/api)")
	}
	if len(v) > 253 || !subjectKeyPattern.MatchString(v) {
		return "", "", fmt.Errorf("invalid subject %q: expected host and path without tag or digest (e.g. github.com/acme/api)", key)
	}
	return k, v, nil
}

// NormalizeGitSHA validates an optional 40- or 64-character hex commit SHA.
func NormalizeGitSHA(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if !gitSHAPattern.MatchString(v) {
		return "", fmt.Errorf("invalid git-sha %q: expected 40 or 64 hex characters", raw)
	}
	return v, nil
}

// NormalizeEndpoints splits comma-separated inputs, normalizes each public
// endpoint (host or host/path, e.g. api.example.com or api.example.com/auth),
// deduplicates them, and enforces the 1..MaxEndpoints bound.
func NormalizeEndpoints(inputs []string) ([]string, error) {
	var endpoints []string
	for _, entry := range inputs {
		for _, part := range strings.Split(entry, ",") {
			raw := strings.TrimSpace(part)
			if raw == "" {
				continue
			}
			ep, err := normalizeEndpoint(raw)
			if err != nil {
				return nil, err
			}
			if !slices.Contains(endpoints, ep) {
				endpoints = append(endpoints, ep)
			}
		}
	}
	if len(endpoints) == 0 {
		return nil, errors.New("at least one public endpoint is required (pass --endpoint api.example.com or --endpoint api.example.com/auth)")
	}
	if len(endpoints) > MaxEndpoints {
		return nil, fmt.Errorf("too many endpoints (%d): at most %d allowed per upload", len(endpoints), MaxEndpoints)
	}
	return endpoints, nil
}

func normalizeEndpoint(raw string) (string, error) {
	if strings.Contains(raw, "://") {
		return "", fmt.Errorf("invalid endpoint %q: omit the URL scheme (use e.g. api.example.com or api.example.com/auth)", raw)
	}
	if strings.ContainsAny(raw, "?# \t\r\n") {
		return "", fmt.Errorf("invalid endpoint %q: query strings, fragments, and whitespace are not allowed", raw)
	}
	host, path, hasPath := strings.Cut(raw, "/")
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return "", fmt.Errorf("invalid endpoint %q: hostname is required", raw)
	}
	result := host
	if hasPath {
		trimmedPath := strings.TrimRight(path, "/")
		if trimmedPath != "" {
			if strings.HasPrefix(trimmedPath, "/") || strings.Contains(trimmedPath, "//") {
				return "", fmt.Errorf("invalid endpoint %q: empty path segment", raw)
			}
			result = host + "/" + trimmedPath
		}
	}
	if len(result) > 253 {
		return "", fmt.Errorf("invalid endpoint %q: exceeds 253 characters", raw)
	}
	return result, nil
}

// NormalizeRequestID validates an optional UUID or generates a fresh UUID v4.
func NormalizeRequestID(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return NewRequestID()
	}
	if !uuidPattern.MatchString(v) {
		return "", fmt.Errorf("invalid request-id %q: expected a UUID", raw)
	}
	return v, nil
}

// NewRequestID generates a random RFC 4122 UUID v4 string.
func NewRequestID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate request id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
