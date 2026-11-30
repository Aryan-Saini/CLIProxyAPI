package codex

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/json"
)

// Device code sign-in, mirroring openai/codex codex-rs/login/src/device_code_auth.rs.
// The user opens DeviceVerificationURL and enters the user code while the caller polls.
const (
	DeviceVerificationURL = "https://auth.openai.com/codex/device"
	// DeviceRedirectURI is the redirect_uri the authorization code from a device
	// login must be exchanged with.
	DeviceRedirectURI = "https://auth.openai.com/deviceauth/callback"
	// DeviceTimeout matches the Codex CLI: a device code is good for 15 minutes.
	DeviceTimeout = 15 * time.Minute

	deviceDefaultPollInterval = 5 * time.Second
	deviceErrorBodyLimit      = 300
)

// Device endpoints are variables so tests can point them at an httptest server.
var (
	DeviceUserCodeURL = "https://auth.openai.com/api/accounts/deviceauth/usercode"
	DeviceTokenURL    = "https://auth.openai.com/api/accounts/deviceauth/token"
)

// ErrDeviceCodeExpired is returned by WaitForDeviceAuthorization when the user
// did not finish signing in before the device code expired.
var ErrDeviceCodeExpired = errors.New("codex device code expired before sign-in finished")

// ErrDeviceCodeUnavailable is returned by RequestDeviceCode when OpenAI answers 404,
// which the Codex CLI reports as device code login not being enabled.
var ErrDeviceCodeUnavailable = errors.New("codex device code sign-in is not available")

// DeviceCode is a started device login. UserCode is shown to the user; the rest
// stays server side and is only used for polling.
type DeviceCode struct {
	DeviceAuthID string
	UserCode     string
	Interval     time.Duration
	ExpiresAt    time.Time
}

// ExpiresIn is the whole number of seconds left on the code, never negative.
func (d *DeviceCode) ExpiresIn(now time.Time) int {
	if d == nil || d.ExpiresAt.IsZero() {
		return int(DeviceTimeout / time.Second)
	}
	left := int(d.ExpiresAt.Sub(now) / time.Second)
	if left < 0 {
		return 0
	}
	return left
}

// DeviceAuthorization is what the token endpoint returns once the user approved
// the code: an authorization code plus the PKCE pair OpenAI generated for it.
type DeviceAuthorization struct {
	AuthorizationCode string `json:"authorization_code"`
	CodeVerifier      string `json:"code_verifier"`
	CodeChallenge     string `json:"code_challenge"`
}

type deviceUserCodeResponse struct {
	DeviceAuthID string          `json:"device_auth_id"`
	UserCode     string          `json:"user_code"`
	UserCodeAlt  string          `json:"usercode"`
	Interval     json.RawMessage `json:"interval"`
	ExpiresAt    json.RawMessage `json:"expires_at"`
}

// RequestDeviceCode starts a device login and returns the code to show the user.
func (o *CodexAuth) RequestDeviceCode(ctx context.Context) (*DeviceCode, error) {
	status, body, errPost := o.postDeviceJSON(ctx, DeviceUserCodeURL, map[string]string{"client_id": ClientID})
	if errPost != nil {
		return nil, fmt.Errorf("request codex device code: %w", errPost)
	}
	if status == http.StatusNotFound {
		return nil, ErrDeviceCodeUnavailable
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("codex device code request failed with status %d: %s", status, truncateDeviceBody(body))
	}
	var parsed deviceUserCodeResponse
	if errUnmarshal := json.Unmarshal(body, &parsed); errUnmarshal != nil {
		return nil, fmt.Errorf("decode codex device code response: %w", errUnmarshal)
	}
	userCode := strings.TrimSpace(parsed.UserCode)
	if userCode == "" {
		userCode = strings.TrimSpace(parsed.UserCodeAlt)
	}
	deviceAuthID := strings.TrimSpace(parsed.DeviceAuthID)
	if userCode == "" || deviceAuthID == "" {
		return nil, fmt.Errorf("codex device code response is missing device_auth_id or user_code")
	}
	now := time.Now()
	expiresAt := now.Add(DeviceTimeout)
	if parsedExpiry, ok := parseDeviceExpiresAt(parsed.ExpiresAt); ok && parsedExpiry.After(now) && parsedExpiry.Before(expiresAt) {
		expiresAt = parsedExpiry
	}
	return &DeviceCode{
		DeviceAuthID: deviceAuthID,
		UserCode:     userCode,
		Interval:     ParseDevicePollInterval(parsed.Interval),
		ExpiresAt:    expiresAt,
	}, nil
}

// PollDeviceAuthorization polls until the user approves the code, the code expires
// (ErrDeviceCodeExpired), ctx is cancelled, or OpenAI returns an unexpected status.
// 403 and 404 mean "not approved yet", as in the Codex CLI.
func (o *CodexAuth) PollDeviceAuthorization(ctx context.Context, device *DeviceCode) (*DeviceAuthorization, error) {
	if device == nil {
		return nil, fmt.Errorf("codex device code is required")
	}
	deadline := device.ExpiresAt
	if deadline.IsZero() {
		deadline = time.Now().Add(DeviceTimeout)
	}
	interval := device.Interval
	if interval <= 0 {
		interval = deviceDefaultPollInterval
	}
	request := map[string]string{"device_auth_id": device.DeviceAuthID, "user_code": device.UserCode}
	for {
		status, body, errPost := o.postDeviceJSON(ctx, DeviceTokenURL, request)
		if errPost != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("poll codex device token: %w", errPost)
		}
		switch {
		case status >= 200 && status < 300:
			var parsed DeviceAuthorization
			if errUnmarshal := json.Unmarshal(body, &parsed); errUnmarshal != nil {
				return nil, fmt.Errorf("decode codex device token response: %w", errUnmarshal)
			}
			parsed.AuthorizationCode = strings.TrimSpace(parsed.AuthorizationCode)
			parsed.CodeVerifier = strings.TrimSpace(parsed.CodeVerifier)
			parsed.CodeChallenge = strings.TrimSpace(parsed.CodeChallenge)
			if parsed.AuthorizationCode == "" || parsed.CodeVerifier == "" {
				return nil, fmt.Errorf("codex device token response is missing authorization_code or code_verifier")
			}
			return &parsed, nil
		case status == http.StatusForbidden || status == http.StatusNotFound:
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, ErrDeviceCodeExpired
			}
			wait := min(interval, remaining)
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		default:
			return nil, fmt.Errorf("codex device token polling failed with status %d: %s", status, truncateDeviceBody(body))
		}
	}
}

// WaitForDeviceAuthorization polls for approval and exchanges the resulting code
// at the OAuth token endpoint with DeviceRedirectURI.
func (o *CodexAuth) WaitForDeviceAuthorization(ctx context.Context, device *DeviceCode) (*CodexAuthBundle, error) {
	authorization, errPoll := o.PollDeviceAuthorization(ctx, device)
	if errPoll != nil {
		return nil, errPoll
	}
	bundle, errExchange := o.ExchangeCodeForTokensWithRedirect(ctx, authorization.AuthorizationCode, DeviceRedirectURI, &PKCECodes{
		CodeVerifier:  authorization.CodeVerifier,
		CodeChallenge: authorization.CodeChallenge,
	})
	if errExchange != nil {
		return nil, NewAuthenticationError(ErrCodeExchangeFailed, errExchange)
	}
	return bundle, nil
}

func (o *CodexAuth) postDeviceJSON(ctx context.Context, endpoint string, payload map[string]string) (int, []byte, error) {
	encoded, errMarshal := json.Marshal(payload)
	if errMarshal != nil {
		return 0, nil, fmt.Errorf("encode request: %w", errMarshal)
	}
	req, errRequest := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if errRequest != nil {
		return 0, nil, fmt.Errorf("create request: %w", errRequest)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := o.httpClient
	if client == nil {
		client = http.DefaultClient
	}
	resp, errDo := client.Do(req)
	if errDo != nil {
		return 0, nil, errDo
	}
	defer func() { _ = resp.Body.Close() }()
	body, errRead := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if errRead != nil {
		return 0, nil, fmt.Errorf("read response: %w", errRead)
	}
	return resp.StatusCode, body, nil
}

// ParseDevicePollInterval reads the poll interval, which OpenAI sends as a string
// of seconds (numbers are accepted too). Missing or invalid values fall back to 5s.
func ParseDevicePollInterval(raw json.RawMessage) time.Duration {
	if len(raw) == 0 {
		return deviceDefaultPollInterval
	}
	var asString string
	if errString := json.Unmarshal(raw, &asString); errString == nil {
		if seconds, errAtoi := strconv.Atoi(strings.TrimSpace(asString)); errAtoi == nil && seconds > 0 {
			return time.Duration(seconds) * time.Second
		}
		return deviceDefaultPollInterval
	}
	var asInt int
	if errInt := json.Unmarshal(raw, &asInt); errInt == nil && asInt > 0 {
		return time.Duration(asInt) * time.Second
	}
	return deviceDefaultPollInterval
}

// parseDeviceExpiresAt accepts an RFC 3339 string or unix seconds.
func parseDeviceExpiresAt(raw json.RawMessage) (time.Time, bool) {
	if len(raw) == 0 {
		return time.Time{}, false
	}
	var asString string
	if errString := json.Unmarshal(raw, &asString); errString == nil {
		asString = strings.TrimSpace(asString)
		if parsed, errParse := time.Parse(time.RFC3339, asString); errParse == nil {
			return parsed, true
		}
		if seconds, errAtoi := strconv.ParseInt(asString, 10, 64); errAtoi == nil && seconds > 0 {
			return time.Unix(seconds, 0), true
		}
		return time.Time{}, false
	}
	var asInt int64
	if errInt := json.Unmarshal(raw, &asInt); errInt == nil && asInt > 0 {
		return time.Unix(asInt, 0), true
	}
	return time.Time{}, false
}

func truncateDeviceBody(body []byte) string {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return "empty response body"
	}
	if len(trimmed) > deviceErrorBodyLimit {
		return trimmed[:deviceErrorBodyLimit] + "..."
	}
	return trimmed
}
