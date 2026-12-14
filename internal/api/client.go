package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/shieldswarm/cli/internal/version"
)

const (
	// DefaultControlPlaneURL is the production ShieldSwarm Control Plane origin.
	DefaultControlPlaneURL = "https://app.shieldswarm.com"

	exchangeAPIKeyProcedure       = "/shieldswarm.controlplane.v1.GlobalService/ExchangeApiKey"
	uploadProspectorSBOMProcedure = "/shieldswarm.integration.v1.IntegrationService/UploadProspectorSbom"
	listProspectorSBOMsProcedure  = "/shieldswarm.integration.v1.IntegrationService/ListProspectorSboms"

	maxErrorBodyBytes    = 64 << 10
	maxResponseBodyBytes = 16 << 20
	defaultMaxAttempts   = 3
)

// Client calls the ShieldSwarm Control Plane and Regional Data Zone Connect JSON APIs.
type Client struct {
	controlPlaneURL string
	httpClient      *http.Client
	maxAttempts     int
	retryBackoff    func(attempt int) time.Duration
}

// Option customizes a Client.
type Option func(*Client)

// WithHTTPClient overrides the underlying HTTP client (useful in tests).
func WithHTTPClient(httpClient *http.Client) Option {
	return func(c *Client) {
		if httpClient != nil {
			c.httpClient = httpClient
		}
	}
}

// WithMaxAttempts sets the maximum number of request attempts (minimum 1).
func WithMaxAttempts(attempts int) Option {
	return func(c *Client) {
		if attempts >= 1 {
			c.maxAttempts = attempts
		}
	}
}

// WithRetryBackoff overrides the delay between retry attempts.
func WithRetryBackoff(fn func(attempt int) time.Duration) Option {
	return func(c *Client) {
		if fn != nil {
			c.retryBackoff = fn
		}
	}
}

// NewClient constructs a Client bound to the given Control Plane origin.
func NewClient(controlPlaneURL string, opts ...Option) (*Client, error) {
	origin, err := normalizeOrigin(controlPlaneURL)
	if err != nil {
		return nil, fmt.Errorf("invalid api-url: %w", err)
	}
	baseHTTP := &http.Client{
		Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Refuse redirects so bearer credentials are never forwarded elsewhere.
			return http.ErrUseLastResponse
		},
	}
	c := &Client{
		controlPlaneURL: origin,
		httpClient:      baseHTTP,
		maxAttempts:     defaultMaxAttempts,
		retryBackoff: func(attempt int) time.Duration {
			return time.Duration(attempt) * 500 * time.Millisecond
		},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c, nil
}

// Bootstrap is the regional connection returned by token exchange.
type Bootstrap struct {
	ContractVersion string   `json:"contractVersion"`
	APIOrigin       string   `json:"apiOrigin"`
	AccessToken     string   `json:"accessToken"`
	ExpiresAt       string   `json:"expiresAt"`
	Capabilities    []string `json:"capabilities"`
	Issuer          string   `json:"issuer"`
	Audience        string   `json:"audience"`
}

// SBOMSubject identifies a repository or container image.
type SBOMSubject struct {
	Kind string `json:"kind"`
	Key  string `json:"key"`
}

// UploadSBOMRequest is the wire payload for UploadProspectorSbom.
type UploadSBOMRequest struct {
	RequestID string      `json:"requestId"`
	Subject   SBOMSubject `json:"subject"`
	GitSHA    string      `json:"gitSha,omitempty"`
	Document  []byte      `json:"document"`
	Hostnames []string    `json:"hostnames"`
}

// FlexInt64 decodes proto3 JSON int64 fields encoded as either strings or numbers.
type FlexInt64 int64

func (n *FlexInt64) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*n = 0
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return err
		}
		if s == "" {
			*n = 0
			return nil
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return err
		}
		*n = FlexInt64(v)
		return nil
	}
	v, err := strconv.ParseInt(string(trimmed), 10, 64)
	if err != nil {
		return err
	}
	*n = FlexInt64(v)
	return nil
}

// SBOM describes a stored SBOM document in ShieldSwarm.
type SBOM struct {
	ID                     string      `json:"id"`
	Subject                SBOMSubject `json:"subject"`
	GitSHA                 string      `json:"gitSha,omitempty"`
	Format                 string      `json:"format"`
	SpecVersion            string      `json:"specVersion"`
	Components             FlexInt64   `json:"components"`
	UnidentifiedComponents FlexInt64   `json:"unidentifiedComponents"`
	ReceivedAt             string      `json:"receivedAt,omitempty"`
	Current                bool        `json:"current"`
	MatchedDatasetVersion  string      `json:"matchedDatasetVersion,omitempty"`
	Hostnames              []string    `json:"hostnames,omitempty"`
}

// UploadSBOMResult is the result of UploadProspectorSbom.
type UploadSBOMResult struct {
	SBOM         SBOM      `json:"sbom"`
	OpenFindings FlexInt64 `json:"openFindings"`
}

// ListSBOMsRequest filters and pages ListProspectorSboms.
type ListSBOMsRequest struct {
	Subject   *SBOMSubject `json:"subject,omitempty"`
	PageSize  int32        `json:"pageSize,omitempty"`
	PageToken string       `json:"pageToken,omitempty"`
}

// ListSBOMsPage is a single page of SBOM records.
type ListSBOMsPage struct {
	Items         []SBOM `json:"items"`
	NextPageToken string `json:"nextPageToken,omitempty"`
}

// Problem is the structured diagnostic returned in the X-ShieldSwarm-Error header.
type Problem struct {
	Version     int    `json:"version,omitempty"`
	Code        string `json:"code,omitempty"`
	Source      string `json:"source,omitempty"`
	Title       string `json:"title,omitempty"`
	Message     string `json:"message,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	Retryable   bool   `json:"retryable,omitempty"`
	Reference   string `json:"reference,omitempty"`
	Status      string `json:"status,omitempty"`
}

// APIError represents a non-2xx API failure without exposing secret material.
type APIError struct {
	StatusCode  int
	ConnectCode string
	Message     string
	RequestID   string
	Problem     *Problem
}

func (e *APIError) Error() string {
	var parts []string
	if e.Problem != nil && e.Problem.Code != "" {
		msg := e.Problem.Message
		if msg == "" {
			msg = e.Message
		}
		parts = append(parts, fmt.Sprintf("%s: %s", e.Problem.Code, msg))
		if e.Problem.Remediation != "" {
			parts = append(parts, e.Problem.Remediation)
		}
		if e.Problem.Reference != "" {
			parts = append(parts, fmt.Sprintf("(ref: %s)", e.Problem.Reference))
		}
		return strings.Join(parts, " ")
	}
	code := e.ConnectCode
	if code == "" {
		code = http.StatusText(e.StatusCode)
	}
	msg := e.Message
	if msg == "" {
		msg = fmt.Sprintf("HTTP %d", e.StatusCode)
	}
	if e.RequestID != "" {
		return fmt.Sprintf("%s: %s (request_id: %s)", code, msg, e.RequestID)
	}
	return fmt.Sprintf("%s: %s", code, msg)
}

func (e *APIError) isRetryable() bool {
	if e.Problem != nil {
		return e.Problem.Retryable
	}
	switch e.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	switch e.ConnectCode {
	case "unavailable", "resource_exhausted", "deadline_exceeded":
		return true
	}
	return false
}

// ExchangeAPIKey trades a ShieldSwarm personal or service-account API key for a
// short-lived regional bootstrap.
func (c *Client) ExchangeAPIKey(ctx context.Context, workspace, apiKey string) (Bootstrap, error) {
	if strings.TrimSpace(apiKey) == "" {
		return Bootstrap{}, errors.New("API key is required")
	}
	normalizedWorkspace, err := NormalizeWorkspace(workspace)
	if err != nil {
		return Bootstrap{}, err
	}
	reqBody := struct {
		Workspace string `json:"workspace"`
	}{Workspace: normalizedWorkspace}
	var respBody struct {
		Bootstrap Bootstrap `json:"bootstrap"`
	}
	if err := c.callJSON(ctx, c.controlPlaneURL+exchangeAPIKeyProcedure, apiKey, reqBody, &respBody); err != nil {
		return Bootstrap{}, err
	}
	if respBody.Bootstrap.APIOrigin == "" || respBody.Bootstrap.AccessToken == "" {
		return Bootstrap{}, errors.New("control plane returned an incomplete regional bootstrap")
	}
	origin, err := normalizeOrigin(respBody.Bootstrap.APIOrigin)
	if err != nil {
		return Bootstrap{}, fmt.Errorf("control plane returned invalid regional api_origin: %w", err)
	}
	respBody.Bootstrap.APIOrigin = origin
	return respBody.Bootstrap, nil
}

// UploadSBOM uploads an SBOM directly to the workspace's Regional Data Zone.
func (c *Client) UploadSBOM(ctx context.Context, bootstrap Bootstrap, req UploadSBOMRequest) (UploadSBOMResult, error) {
	origin, err := normalizeOrigin(bootstrap.APIOrigin)
	if err != nil {
		return UploadSBOMResult{}, fmt.Errorf("invalid regional api_origin: %w", err)
	}
	var respBody struct {
		Upload UploadSBOMResult `json:"upload"`
	}
	if err := c.callJSON(ctx, origin+uploadProspectorSBOMProcedure, bootstrap.AccessToken, req, &respBody); err != nil {
		return UploadSBOMResult{}, err
	}
	return respBody.Upload, nil
}

// ListSBOMs lists uploaded SBOMs from the workspace's Regional Data Zone.
func (c *Client) ListSBOMs(ctx context.Context, bootstrap Bootstrap, req ListSBOMsRequest) (ListSBOMsPage, error) {
	origin, err := normalizeOrigin(bootstrap.APIOrigin)
	if err != nil {
		return ListSBOMsPage{}, fmt.Errorf("invalid regional api_origin: %w", err)
	}
	var respBody struct {
		Page ListSBOMsPage `json:"page"`
	}
	if err := c.callJSON(ctx, origin+listProspectorSBOMsProcedure, bootstrap.AccessToken, req, &respBody); err != nil {
		return ListSBOMsPage{}, err
	}
	return respBody.Page, nil
}

func (c *Client) callJSON(ctx context.Context, endpoint, bearerToken string, requestPayload, responsePayload any) error {
	bodyBytes, err := json.Marshal(requestPayload)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	var lastErr error
	for attempt := 1; attempt <= c.maxAttempts; attempt++ {
		if attempt > 1 {
			delay := c.retryBackoff(attempt - 1)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
		}
		err = c.doOnce(ctx, endpoint, bearerToken, bodyBytes, responsePayload)
		if err == nil {
			return nil
		}
		lastErr = err
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		var apiErr *APIError
		if errors.As(err, &apiErr) {
			if !apiErr.isRetryable() {
				return err
			}
			continue
		}
	}
	return lastErr
}

func (c *Client) doOnce(ctx context.Context, endpoint, bearerToken string, bodyBytes []byte, responsePayload any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set("User-Agent", version.UserAgent())
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return parseAPIError(resp)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes+1))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if len(raw) > maxResponseBodyBytes {
		return errors.New("response exceeded maximum allowed size")
	}
	if err := json.Unmarshal(raw, responsePayload); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

func parseAPIError(resp *http.Response) *APIError {
	apiErr := &APIError{
		StatusCode: resp.StatusCode,
		RequestID:  resp.Header.Get("X-Request-Id"),
	}
	if problemHeader := resp.Header.Get("X-ShieldSwarm-Error"); problemHeader != "" {
		var p Problem
		if json.Unmarshal([]byte(problemHeader), &p) == nil && (p.Code != "" || p.Message != "") {
			apiErr.Problem = &p
		}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	var connectErr struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &connectErr) == nil {
		apiErr.ConnectCode = connectErr.Code
		apiErr.Message = connectErr.Message
	}
	return apiErr
}

// NormalizeWorkspace accepts either "workspaces/<uuid>" or a bare UUID and
// returns the canonical resource name "workspaces/<uuid>".
func NormalizeWorkspace(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errors.New("workspace is required (pass --workspace or set SHIELDSWARM_WORKSPACE)")
	}
	v = strings.TrimPrefix(v, "workspaces/")
	if !isUUID(v) {
		return "", fmt.Errorf("invalid workspace %q: expected a UUID or workspaces/<uuid>", raw)
	}
	return "workspaces/" + strings.ToLower(v), nil
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, ch := range s {
		switch i {
		case 8, 13, 18, 23:
			if ch != '-' {
				return false
			}
		default:
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
				return false
			}
		}
	}
	return true
}

func normalizeOrigin(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("must be an http(s) URL without credentials: %q", raw)
	}
	return trimmed, nil
}
