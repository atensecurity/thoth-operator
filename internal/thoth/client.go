package thoth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	defaultTimeout      = 30 * time.Second
	defaultRetryMax     = 4
	defaultRetryBase    = 300 * time.Millisecond
	defaultRetryMaxWait = 5 * time.Second

	// maxRetryAfter caps how long a server's Retry-After can make us wait.
	maxRetryAfter = 30 * time.Second
	// maxResponseBytes caps how much of a response body the client reads. It is
	// sized above the largest export batch (5000 decision rows).
	maxResponseBytes = 16 << 20
)

// retryPolicy holds the retry timing; tests shrink it.
type retryPolicy struct {
	base          time.Duration
	maxWait       time.Duration
	maxRetryAfter time.Duration
}

func defaultRetryPolicy() retryPolicy {
	return retryPolicy{base: defaultRetryBase, maxWait: defaultRetryMaxWait, maxRetryAfter: maxRetryAfter}
}

// delay returns how long to wait before retry number attempt (1-based). A
// valid Retry-After header (seconds or HTTP-date) wins, capped at
// maxRetryAfter; otherwise exponential backoff applies.
func (p retryPolicy) delay(attempt int, h http.Header) time.Duration {
	if h != nil {
		if raw := strings.TrimSpace(h.Get("Retry-After")); raw != "" {
			var d time.Duration
			ok := false
			if secs, err := strconv.Atoi(raw); err == nil && secs >= 0 {
				d, ok = time.Duration(secs)*time.Second, true
			} else if when, err := http.ParseTime(raw); err == nil {
				d, ok = time.Until(when), true
				if d < 0 {
					d = 0
				}
			}
			if ok {
				if d > p.maxRetryAfter {
					d = p.maxRetryAfter
				}
				return d
			}
		}
	}
	d := time.Duration(float64(p.base) * math.Pow(2, float64(attempt-1)))
	if d > p.maxWait {
		d = p.maxWait
	}
	return d
}

type ClientOptions struct {
	TenantID           string
	ApexDomain         string
	APIBaseURL         string
	AuthToken          string
	AuthMode           string
	UserAgent          string
	ProvisionedVia     string
	Provisioner        string
	ProvisionerVersion string
	Timeout            time.Duration
	// CABundlePEM, when set, is appended to the system roots for calls to
	// the workspace API.
	CABundlePEM []byte
}

type Client struct {
	baseURL        string
	tenantID       string
	authToken      string
	authMode       string
	userAgent      string
	provisionedVia string
	provisioner    string
	provisionerVer string
	httpClient     *http.Client
	retry          retryPolicy
}

type APIError struct {
	StatusCode int
	Code       string
	Message    string
	Body       string
}

// IsNotFound reports whether err is an API 404.
func IsNotFound(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusNotFound
	}
	return false
}

func (e *APIError) Error() string {
	if e == nil {
		return ""
	}
	if e.Code != "" {
		return fmt.Sprintf("thoth API error (%d %s): %s", e.StatusCode, e.Code, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("thoth API error (%d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("thoth API error (%d)", e.StatusCode)
}

// sharedAPIBaseURL serves trial and self-serve workspaces, which share one
// runtime and are named by a 32-character workspace ID.
const sharedAPIBaseURL = "https://api.atensecurity.com"

// defaultAPIBaseURL is the GovAPI address when none is configured: the shared
// runtime for a workspace ID, otherwise the tenant's dedicated grid host.
func defaultAPIBaseURL(tenantID, apex string) string {
	if isSharedWorkspaceID(tenantID) {
		return sharedAPIBaseURL
	}
	if apex == "" {
		apex = "atensecurity.com"
	}
	return fmt.Sprintf("https://grid.%s.%s", tenantID, apex)
}

// isSharedWorkspaceID reports a 32-character lowercase hex workspace ID.
func isSharedWorkspaceID(tenantID string) bool {
	if len(tenantID) != 32 {
		return false
	}
	for _, c := range tenantID {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func NewClient(opts ClientOptions) (*Client, error) {
	tenantID := strings.TrimSpace(opts.TenantID)
	if tenantID == "" {
		return nil, errors.New("tenantId is required")
	}
	token := strings.TrimSpace(opts.AuthToken)
	if token == "" {
		return nil, errors.New("auth token is required")
	}

	baseURL := strings.TrimSpace(opts.APIBaseURL)
	if baseURL == "" {
		baseURL = defaultAPIBaseURL(tenantID, strings.TrimSpace(opts.ApexDomain))
	}
	baseURL = strings.TrimRight(baseURL, "/")
	parsedBase, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("invalid base URL: %w", err)
	}
	if parsedBase.User != nil {
		// Go turns URL userinfo into a Basic Authorization header, which would
		// replace the workspace credential the client sends.
		return nil, errors.New("base URL must not contain credentials (user:password@host)")
	}
	if parsedBase.Scheme == "http" && !isLoopbackHost(parsedBase.Hostname()) {
		return nil, fmt.Errorf("base URL %q must use https (plain http is only allowed for localhost, 127.0.0.1 or ::1)", baseURL)
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(opts.CABundlePEM) > 0 {
		pool, poolErr := x509.SystemCertPool()
		if poolErr != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(opts.CABundlePEM) {
			return nil, errors.New("CA bundle contains no valid PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	transport.TLSClientConfig = tlsCfg

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	return &Client{
		baseURL:        baseURL,
		tenantID:       tenantID,
		authToken:      token,
		authMode:       canonicalAuthMode(opts.AuthMode, token),
		userAgent:      strings.TrimSpace(opts.UserAgent),
		provisionedVia: strings.TrimSpace(strings.ToLower(opts.ProvisionedVia)),
		provisioner:    strings.TrimSpace(opts.Provisioner),
		provisionerVer: strings.TrimSpace(opts.ProvisionerVersion),
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			// The workspace API does not redirect. Following one would send the
			// API key header to whatever host answers, so stop and report it.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		retry: defaultRetryPolicy(),
	}, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) EndpointURL() string {
	return c.baseURL
}

// IsSharedWorkspace reports whether this client talks to the shared Thoth
// runtime (api.atensecurity.com, the default for a 32-hex workspace id).
// Dedicated and customer-hosted workspaces are not shared.
func (c *Client) IsSharedWorkspace() bool {
	u, err := url.Parse(c.baseURL)
	if err != nil {
		return false
	}
	shared, err := url.Parse(sharedAPIBaseURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), shared.Hostname())
}

// IsLoopbackURL reports whether rawURL's host is localhost or a loopback IP.
func IsLoopbackURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	return err == nil && isLoopbackHost(u.Hostname())
}

// Target fingerprints the workspace this client talks to: its tenant id and
// normalised API base URL (lower-case host, no trailing slash). Two clients
// with the same target publish to the same place.
func (c *Client) Target() string {
	base := strings.TrimRight(c.baseURL, "/")
	if u, err := url.Parse(base); err == nil && u.Host != "" {
		u.Host = strings.ToLower(u.Host)
		u.Scheme = strings.ToLower(u.Scheme)
		base = strings.TrimRight(u.String(), "/")
	}
	sum := sha256.Sum256([]byte(c.tenantID + "\n" + base))
	return hex.EncodeToString(sum[:])
}

func (c *Client) UpdateTenantSettings(ctx context.Context, payload map[string]any) error {
	_, err := c.doJSON(ctx, http.MethodPut, c.tenantPath("settings"), nil, payload, nil, true)
	return err
}

func (c *Client) GetTenantSettings(ctx context.Context) (map[string]any, error) {
	out := map[string]any{}
	_, err := c.doJSON(ctx, http.MethodGet, c.tenantPath("settings"), nil, nil, &out, true)
	return out, err
}

func (c *Client) TestWebhook(ctx context.Context) (map[string]any, error) {
	out := map[string]any{}
	_, err := c.doJSON(ctx, http.MethodPost, c.tenantPath("settings/webhook/test"), nil, map[string]any{}, &out, false)
	return out, err
}

func (c *Client) UpsertMDMProvider(ctx context.Context, payload map[string]any) error {
	_, err := c.doJSON(ctx, http.MethodPost, c.tenantPath("mdm/providers"), nil, payload, nil, true)
	return err
}

func (c *Client) ListMCPVendors(ctx context.Context, approved *bool) ([]map[string]any, error) {
	query := map[string]string{}
	if approved != nil {
		query["approved"] = fmt.Sprintf("%t", *approved)
	}
	out := map[string]any{}
	_, err := c.doJSON(ctx, http.MethodGet, c.tenantPath("mcp/vendors"), query, nil, &out, true)
	if err != nil {
		return nil, err
	}
	return extractDataArray(out)
}

func (c *Client) GetMCPVendor(ctx context.Context, vendorID string) (map[string]any, error) {
	normalized := strings.TrimSpace(vendorID)
	if normalized == "" {
		return nil, errors.New("vendor_id must be non-empty")
	}
	out := map[string]any{}
	path := c.tenantPath(fmt.Sprintf("mcp/vendors/%s", url.PathEscape(normalized)))
	_, err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out, true)
	return out, err
}

func (c *Client) CreateMCPVendor(ctx context.Context, payload map[string]any) (map[string]any, error) {
	out := map[string]any{}
	_, err := c.doJSON(ctx, http.MethodPost, c.tenantPath("mcp/vendors"), nil, payload, &out, false)
	return out, err
}

func (c *Client) UpdateMCPVendor(ctx context.Context, vendorID string, payload map[string]any) (map[string]any, error) {
	normalized := strings.TrimSpace(vendorID)
	if normalized == "" {
		return nil, errors.New("vendor_id must be non-empty")
	}
	out := map[string]any{}
	path := c.tenantPath(fmt.Sprintf("mcp/vendors/%s", url.PathEscape(normalized)))
	_, err := c.doJSON(ctx, http.MethodPut, path, nil, payload, &out, false)
	return out, err
}

func (c *Client) DeleteMCPVendor(ctx context.Context, vendorID string) error {
	normalized := strings.TrimSpace(vendorID)
	if normalized == "" {
		return errors.New("vendor_id must be non-empty")
	}
	path := c.tenantPath(fmt.Sprintf("mcp/vendors/%s", url.PathEscape(normalized)))
	_, err := c.doJSON(ctx, http.MethodDelete, path, nil, nil, nil, false)
	return err
}

func (c *Client) GetMCPInventoryReport(ctx context.Context, windowHours int64) (map[string]any, error) {
	out := map[string]any{}
	query := map[string]string{}
	if windowHours > 0 {
		query["window_hours"] = strconv.FormatInt(windowHours, 10)
	}
	_, err := c.doJSON(ctx, http.MethodGet, c.tenantPath("mcp/inventory/report"), query, nil, &out, true)
	return out, err
}

func (c *Client) VerifyMCPCatalog(ctx context.Context, environment string, payload map[string]any) (map[string]any, error) {
	out := map[string]any{}
	query := map[string]string{}
	if env := strings.TrimSpace(environment); env != "" {
		query["env"] = env
	}
	if payload == nil {
		payload = map[string]any{}
	}
	_, err := c.doJSON(ctx, http.MethodPost, c.tenantPath("mcp/catalog/verify"), query, payload, &out, false)
	return out, err
}

func (c *Client) TriggerPolicySync(ctx context.Context) error {
	_, err := c.doJSON(ctx, http.MethodPost, c.tenantPath("policies/sync"), nil, map[string]any{}, nil, false)
	return err
}

func (c *Client) ApplyPacksBulk(ctx context.Context, payload map[string]any) error {
	_, err := c.doJSON(ctx, http.MethodPost, c.tenantPath("packs/apply"), nil, payload, nil, false)
	return err
}

func (c *Client) BackfillGovernanceEvidence(ctx context.Context, payload map[string]any) (map[string]any, error) {
	resp, err := c.doJSON(ctx, http.MethodPost, c.governancePath("evidence/thoth/backfill"), nil, payload, nil, false)
	if err == nil {
		return resp, nil
	}
	if !isEvidenceBackfillCompatibilityError(err) {
		return nil, err
	}
	return c.doJSON(ctx, http.MethodPost, c.tenantPath("governance/evidence/thoth/backfill"), nil, payload, nil, false)
}

func (c *Client) BackfillGovernanceDecisionFields(ctx context.Context, payload map[string]any) (map[string]any, error) {
	return c.doJSON(ctx, http.MethodPost, c.tenantPath("governance/backfill-decision-fields"), nil, payload, nil, false)
}

func (c *Client) StartMDMSync(ctx context.Context, provider string) (map[string]any, error) {
	out := map[string]any{}
	path := c.tenantPath(fmt.Sprintf("mdm/providers/%s/sync", strings.TrimSpace(provider)))
	_, err := c.doJSON(ctx, http.MethodPost, path, nil, map[string]any{}, &out, false)
	return out, err
}

func (c *Client) GetMDMSyncJob(ctx context.Context, jobID string) (map[string]any, error) {
	out := map[string]any{}
	path := c.tenantPath(fmt.Sprintf("mdm/sync-jobs/%s", strings.TrimSpace(jobID)))
	_, err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out, true)
	return out, err
}

// CreatePolicyBundle publishes a bundle. A 202 answer means the change is held
// for a person to approve; it returns a *PendingApprovalError and no bundle.
func (c *Client) CreatePolicyBundle(ctx context.Context, payload map[string]any) (map[string]any, error) {
	out := map[string]any{}
	var status int
	_, err := c.doJSONStatus(ctx, http.MethodPost, c.tenantPath("policy-bundles"), nil, payload, &out, false, &status)
	if err != nil {
		return out, err
	}
	if status == http.StatusAccepted {
		pending := &PendingApprovalError{
			ChangeID:          stringField(out, "change_id"),
			Status:            stringField(out, "status"),
			ApprovalReference: stringField(out, "approval_reference"),
			Message:           stringField(out, "message"),
		}
		if t, perr := time.Parse(time.RFC3339, stringField(out, "expires_at")); perr == nil {
			pending.ExpiresAt = t
		}
		return nil, pending
	}
	return out, nil
}

// PolicyBundleChange is the server's view of a held policy bundle change.
type PolicyBundleChange struct {
	ChangeID        string
	Status          string
	AppliedBundleID string
	AppliedVersion  int64
	FailureReason   string
	ExpiresAt       time.Time
	DecidedBy       string
	Message         string
}

// GetPolicyBundleChange reads one policy bundle change. The caller's key needs
// admin read access to policy bundle changes.
func (c *Client) GetPolicyBundleChange(ctx context.Context, changeID string) (*PolicyBundleChange, error) {
	id := strings.TrimSpace(changeID)
	if id == "" || len(id) > 128 {
		return nil, errors.New("policy bundle change id is empty or too long")
	}
	for _, r := range id {
		ok := r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if !ok {
			return nil, errors.New("policy bundle change id contains characters other than letters, digits, '-' and '_'")
		}
	}
	out := map[string]any{}
	path := c.tenantPath("policy-bundle-changes/" + url.PathEscape(id))
	if _, err := c.doJSON(ctx, http.MethodGet, path, nil, nil, &out, true); err != nil {
		return nil, err
	}
	change := &PolicyBundleChange{
		ChangeID:        stringField(out, "change_id"),
		Status:          strings.ToLower(stringField(out, "status")),
		AppliedBundleID: stringField(out, "applied_bundle_id"),
		AppliedVersion:  int64(numberField(out, "applied_version")),
		FailureReason:   stringField(out, "failure_reason"),
		DecidedBy:       stringField(out, "decided_by"),
		Message:         stringField(out, "message"),
	}
	if t, err := time.Parse(time.RFC3339, stringField(out, "expires_at")); err == nil {
		change.ExpiresAt = t
	}
	return change, nil
}

func numberField(m map[string]any, key string) float64 {
	v, _ := m[key].(float64)
	return v
}

func stringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return strings.TrimSpace(v)
}

// PendingApprovalError reports a change the server accepted but is holding
// until a signed-in org admin approves it.
type PendingApprovalError struct {
	ChangeID          string
	Status            string
	ApprovalReference string
	Message           string
	ExpiresAt         time.Time
}

func (e *PendingApprovalError) Error() string {
	msg := fmt.Sprintf("change %s is pending approval", e.ChangeID)
	if e.Message != "" {
		msg += ": " + e.Message
	}
	return msg
}

// IsPendingApproval reports whether err is a *PendingApprovalError.
func IsPendingApproval(err error) (*PendingApprovalError, bool) {
	var p *PendingApprovalError
	if errors.As(err, &p) {
		return p, true
	}
	return nil, false
}

func (c *Client) ExportDecisionMetadata(ctx context.Context, from time.Time, to time.Time, limit int) (map[string]any, error) {
	out := map[string]any{}
	query := map[string]string{
		"from":  from.UTC().Format(time.RFC3339),
		"to":    to.UTC().Format(time.RFC3339),
		"limit": fmt.Sprintf("%d", limit),
	}
	_, err := c.doJSON(ctx, http.MethodGet, c.tenantPath("governance/decision-metadata/export"), query, nil, &out, true)
	return out, err
}

func (c *Client) CollectDecisionMetadata(ctx context.Context, payload map[string]any) (map[string]any, error) {
	out := map[string]any{}
	_, err := c.doJSON(
		ctx,
		http.MethodPost,
		c.tenantPath("governance/moses/training/decision-metadata/collect"),
		nil,
		payload,
		&out,
		false,
	)
	return out, err
}

func (c *Client) tenantPath(path string) string {
	trimmed := strings.TrimPrefix(strings.TrimSpace(path), "/")
	return fmt.Sprintf("/%s/thoth/%s", c.tenantID, trimmed)
}

func (c *Client) governancePath(path string) string {
	trimmed := strings.TrimPrefix(strings.TrimSpace(path), "/")
	return fmt.Sprintf("/%s/governance/%s", c.tenantID, trimmed)
}

func (c *Client) doJSON(
	ctx context.Context,
	method, path string,
	query map[string]string,
	payload map[string]any,
	out any,
	retryable bool,
) (map[string]any, error) {
	return c.doJSONStatus(ctx, method, path, query, payload, out, retryable, nil)
}

// doJSONStatus is doJSON that also reports the final HTTP status through
// status when it is not nil.
func (c *Client) doJSONStatus(
	ctx context.Context,
	method, path string,
	query map[string]string,
	payload map[string]any,
	out any,
	retryable bool,
	status *int,
) (map[string]any, error) {
	fullURL, err := c.buildURL(path, query)
	if err != nil {
		return nil, err
	}

	var bodyBytes []byte
	if payload != nil {
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("marshal request: %w", err)
		}
	}

	for attempt := 1; attempt <= defaultRetryMax; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		var body io.Reader
		if bodyBytes != nil {
			body = bytes.NewReader(bodyBytes)
		}

		req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
		if err != nil {
			return nil, fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Accept", "application/json")
		if c.authMode == "api_key" {
			req.Header.Set("X-Api-Key", c.authToken)
		} else {
			req.Header.Set("Authorization", "Bearer "+c.authToken)
		}
		if c.userAgent != "" {
			req.Header.Set("User-Agent", c.userAgent)
		}
		if c.provisionedVia != "" {
			req.Header.Set("X-Aten-Provisioned-Via", c.provisionedVia)
		}
		if c.provisioner != "" {
			req.Header.Set("X-Aten-Provisioner", c.provisioner)
		}
		if c.provisionerVer != "" {
			req.Header.Set("X-Aten-Provisioner-Version", c.provisionerVer)
		}
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if retryable && attempt < defaultRetryMax && isRetryableNetError(err) {
				if waitErr := c.wait(ctx, c.retry.delay(attempt, nil)); waitErr != nil {
					return nil, waitErr
				}
				continue
			}
			return nil, fmt.Errorf("request failed: %w", err)
		}

		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read response: %w", readErr)
		}
		if len(respBody) > maxResponseBytes {
			return nil, fmt.Errorf("response too large: more than %d bytes", maxResponseBytes)
		}

		if status != nil {
			*status = resp.StatusCode
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(respBody) > 0 {
				if err := json.Unmarshal(respBody, out); err != nil {
					return nil, fmt.Errorf("decode response: %w", err)
				}
			}
			m := map[string]any{}
			if len(respBody) > 0 {
				_ = json.Unmarshal(respBody, &m)
			}
			return m, nil
		}

		apiErr := decodeAPIError(resp.StatusCode, respBody)
		if retryable && attempt < defaultRetryMax && isRetryableStatus(resp.StatusCode) {
			if waitErr := c.wait(ctx, c.retry.delay(attempt, resp.Header)); waitErr != nil {
				return nil, waitErr
			}
			continue
		}

		return nil, apiErr
	}

	return nil, errors.New("max retry attempts exceeded")
}

func (c *Client) buildURL(path string, query map[string]string) (string, error) {
	rel := strings.TrimSpace(path)
	if rel == "" {
		return "", errors.New("path cannot be empty")
	}
	if !strings.HasPrefix(rel, "/") {
		rel = "/" + rel
	}
	parsed, err := url.Parse(c.baseURL + rel)
	if err != nil {
		return "", fmt.Errorf("build URL: %w", err)
	}
	if len(query) > 0 {
		values := parsed.Query()
		for k, v := range query {
			if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
				continue
			}
			values.Set(k, v)
		}
		parsed.RawQuery = values.Encode()
	}
	return parsed.String(), nil
}

func canonicalAuthMode(mode string, token string) string {
	normalized := strings.ToLower(strings.TrimSpace(mode))
	switch normalized {
	case "bearer":
		return "bearer"
	case "api_key":
		return "api_key"
	case "", "auto":
		if strings.HasPrefix(strings.TrimSpace(token), "thoth_") {
			return "api_key"
		}
		return "bearer"
	default:
		if strings.HasPrefix(strings.TrimSpace(token), "thoth_") {
			return "api_key"
		}
		return "bearer"
	}
}

func decodeAPIError(status int, body []byte) error {
	apiErr := &APIError{StatusCode: status, Body: strings.TrimSpace(string(body))}
	if len(body) == 0 {
		return apiErr
	}
	payload := map[string]any{}
	if err := json.Unmarshal(body, &payload); err != nil {
		return apiErr
	}
	if v, ok := payload["error"].(string); ok {
		apiErr.Code = v
	}
	if v, ok := payload["message"].(string); ok {
		apiErr.Message = v
	}
	if apiErr.Message == "" {
		if v, ok := payload["error_description"].(string); ok {
			apiErr.Message = v
		}
	}
	return apiErr
}

func isEvidenceBackfillCompatibilityError(err error) bool {
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	return apiErr.StatusCode == http.StatusNotFound || apiErr.StatusCode == http.StatusMethodNotAllowed
}

func isRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func isRetryableNetError(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EPIPE) {
		return true
	}
	var nerr net.Error
	if errors.As(err, &nerr) && (nerr.Timeout() || nerr.Temporary()) {
		return true
	}
	var uerr *url.Error
	if errors.As(err, &uerr) {
		// A TLS certificate failure will not fix itself; any other
		// transport error from the URL layer is worth another try.
		var certErr x509.UnknownAuthorityError
		var hostErr x509.HostnameError
		var invErr x509.CertificateInvalidError
		return !errors.As(err, &certErr) && !errors.As(err, &hostErr) && !errors.As(err, &invErr)
	}
	return false
}

func (c *Client) wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func extractDataArray(payload map[string]any) ([]map[string]any, error) {
	items := make([]map[string]any, 0)
	raw, ok := payload["data"]
	if !ok {
		return items, nil
	}
	rows, ok := raw.([]any)
	if !ok {
		return nil, errors.New("unexpected API response: data is not an array")
	}
	for _, row := range rows {
		m, ok := row.(map[string]any)
		if !ok {
			continue
		}
		items = append(items, m)
	}
	return items, nil
}
