package management

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// manualClaudeTestService records which redirect the handler used for the
// authorization URL and the exchange.
type manualClaudeTestService struct {
	*targetedTestClaudeOAuthService
	mu               sync.Mutex
	authRedirect     string
	exchangeRedirect string
	exchangeCode     string
}

func (s *manualClaudeTestService) GenerateAuthURLWithRedirect(state string, pkceCodes *claude.PKCECodes, redirectURI string) (string, string, error) {
	s.mu.Lock()
	s.authRedirect = redirectURI
	s.mu.Unlock()
	return (&claude.ClaudeAuth{}).GenerateAuthURLWithRedirect(state, pkceCodes, redirectURI)
}

func (s *manualClaudeTestService) ExchangeCodeForTokensWithRedirect(ctx context.Context, code, state string, pkceCodes *claude.PKCECodes, redirectURI string) (*claude.ClaudeAuthBundle, error) {
	s.mu.Lock()
	s.exchangeRedirect = redirectURI
	s.exchangeCode = code
	s.mu.Unlock()
	return s.ExchangeCodeForTokens(ctx, code, state, pkceCodes)
}

func decodeJSONBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if errUnmarshal := json.Unmarshal(w.Body.Bytes(), &out); errUnmarshal != nil {
		t.Fatalf("unmarshal %s: %v", w.Body.String(), errUnmarshal)
	}
	return out
}

func postJSON(router http.Handler, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	return w
}

func TestAnthropicManualFlowPastedCodeCompletesSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	authDir := t.TempDir()
	svc := &manualClaudeTestService{targetedTestClaudeOAuthService: &targetedTestClaudeOAuthService{
		email:       "manual@example.com",
		accountUUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		orgUUID:     "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
	}}
	origFactory := newClaudeOAuthService
	newClaudeOAuthService = func(*config.Config, string) claudeOAuthService { return svc }
	t.Cleanup(func() { newClaudeOAuthService = origFactory })

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir, Port: 8317}, coreauth.NewManager(nil, nil, nil))
	router := gin.New()
	router.GET("/v0/management/anthropic-auth-url", h.RequestAnthropicToken)
	router.POST("/v0/management/oauth-callback", h.PostOAuthCallback)
	router.GET("/v8/management/oauth/status", h.GetAuthStatus)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/management/anthropic-auth-url?manual=1&is_webui=true", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("auth-url status = %d: %s", w.Code, w.Body.String())
	}
	start := decodeJSONBody(t, w)
	state, _ := start["state"].(string)
	t.Cleanup(func() { CancelOAuthSession(state) })
	if start["status"] != "ok" || start["flow"] != "manual" || state == "" {
		t.Fatalf("auth-url response = %v", start)
	}
	parsed, errParse := url.Parse(start["url"].(string))
	if errParse != nil {
		t.Fatal(errParse)
	}
	if got := parsed.Query().Get("redirect_uri"); got != claude.ManualRedirectURI {
		t.Fatalf("redirect_uri = %q, want %q", got, claude.ManualRedirectURI)
	}
	if parsed.Query().Get("state") != state || parsed.Query().Get("code") != "true" {
		t.Fatalf("auth URL query = %v", parsed.Query())
	}
	callbackForwardersMu.Lock()
	forwarder := callbackForwarders[anthropicCallbackPort]
	callbackForwardersMu.Unlock()
	if forwarder != nil {
		t.Fatal("manual flow started a localhost callback forwarder")
	}

	// A pasted state that disagrees with the session state is rejected.
	if wBad := postJSON(router, "/v0/management/oauth-callback", `{"provider":"anthropic","state":"`+state+`","code":"pasted-code#someotherstate"}`); wBad.Code != http.StatusBadRequest {
		t.Fatalf("mismatched paste status = %d: %s", wBad.Code, wBad.Body.String())
	}

	// The raw "code#state" alone is enough: the state comes from after '#'.
	if wPaste := postJSON(router, "/v0/management/oauth-callback", `{"provider":"anthropic","code":"pasted-code#`+state+`"}`); wPaste.Code != http.StatusOK {
		t.Fatalf("paste status = %d: %s", wPaste.Code, wPaste.Body.String())
	}

	status := pollOAuthStatusUntilDone(t, router, state)
	wantID := claude.CredentialFileName(svc.email, svc.orgUUID, svc.accountUUID)
	if status["status"] != "ok" || status["auth_id"] != wantID || status["saved"] != true {
		t.Fatalf("status = %v, want ok with auth_id %s", status, wantID)
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.authRedirect != claude.ManualRedirectURI || svc.exchangeRedirect != claude.ManualRedirectURI {
		t.Fatalf("redirects auth=%q exchange=%q, want manual", svc.authRedirect, svc.exchangeRedirect)
	}
	if svc.exchangeCode != "pasted-code" {
		t.Fatalf("exchange code = %q, want pasted-code", svc.exchangeCode)
	}
	if _, errStat := os.Stat(filepath.Join(authDir, wantID)); errStat != nil {
		t.Fatalf("credential file not saved: %v", errStat)
	}
}

func TestAnthropicDefaultFlowUnchanged(t *testing.T) {
	gin.SetMode(gin.TestMode)
	svc := &manualClaudeTestService{targetedTestClaudeOAuthService: &targetedTestClaudeOAuthService{}}
	origFactory := newClaudeOAuthService
	newClaudeOAuthService = func(*config.Config, string) claudeOAuthService { return svc }
	t.Cleanup(func() { newClaudeOAuthService = origFactory })

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: t.TempDir(), Port: 8317}, nil)
	router := gin.New()
	router.GET("/v0/management/anthropic-auth-url", h.RequestAnthropicToken)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/management/anthropic-auth-url?manual=0", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("auth-url status = %d: %s", w.Code, w.Body.String())
	}
	start := decodeJSONBody(t, w)
	CancelOAuthSession(start["state"].(string))
	if _, hasFlow := start["flow"]; hasFlow {
		t.Fatalf("default flow response has flow: %v", start)
	}
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.authRedirect != "" {
		t.Fatalf("default flow used the redirect-aware method with %q", svc.authRedirect)
	}
}

// codexDeviceTestService stands in for codex.CodexAuth's device methods.
type codexDeviceTestService struct {
	bundle  *codex.CodexAuthBundle
	waitErr error
	block   bool
}

func (s *codexDeviceTestService) RequestDeviceCode(context.Context) (*codex.DeviceCode, error) {
	return &codex.DeviceCode{DeviceAuthID: "dev-1", UserCode: "WXYZ-9876", Interval: time.Second, ExpiresAt: time.Now().Add(codex.DeviceTimeout)}, nil
}

func (s *codexDeviceTestService) WaitForDeviceAuthorization(ctx context.Context, _ *codex.DeviceCode) (*codex.CodexAuthBundle, error) {
	if s.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.bundle, s.waitErr
}

func (s *codexDeviceTestService) CreateTokenStorage(bundle *codex.CodexAuthBundle) *codex.CodexTokenStorage {
	return codex.NewCodexAuth(nil).CreateTokenStorage(bundle)
}

func codexTestIDToken(t *testing.T, email, accountID, plan string) string {
	t.Helper()
	claims, errMarshal := json.Marshal(map[string]any{
		"email": email,
		"https://api.openai.com/auth": map[string]any{
			"chatgpt_account_id": accountID,
			"chatgpt_plan_type":  plan,
		},
	})
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
}

func startCodexDevice(t *testing.T, svc *codexDeviceTestService) (http.Handler, string, map[string]any) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	origFactory := newCodexDeviceOAuthService
	newCodexDeviceOAuthService = func(*config.Config) codexDeviceOAuthService { return svc }
	t.Cleanup(func() { newCodexDeviceOAuthService = origFactory })

	authDir := t.TempDir()
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir, Port: 8317}, coreauth.NewManager(nil, nil, nil))
	router := gin.New()
	router.GET("/v0/management/codex-device-auth-url", h.RequestCodexDeviceToken)
	router.GET("/v8/management/oauth/status", h.GetAuthStatus)
	router.DELETE("/v0/management/oauth-session", h.CancelAuthSession)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v0/management/codex-device-auth-url", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("codex-device-auth-url status = %d: %s", w.Code, w.Body.String())
	}
	start := decodeJSONBody(t, w)
	state, _ := start["state"].(string)
	t.Cleanup(func() { CancelOAuthSession(state) })
	if start["status"] != "ok" || start["flow"] != "device" || start["url"] != codex.DeviceVerificationURL || start["user_code"] != "WXYZ-9876" || state == "" {
		t.Fatalf("start response = %v", start)
	}
	if expiresIn, _ := start["expires_in"].(float64); expiresIn < 890 || expiresIn > 900 {
		t.Fatalf("expires_in = %v, want about 900", start["expires_in"])
	}
	return router, authDir, start
}

func TestCodexDeviceFlowSavesLikeCodexOAuth(t *testing.T) {
	const email, accountID, plan = "device@example.com", "acct-device-1", "pro"
	svc := &codexDeviceTestService{bundle: &codex.CodexAuthBundle{
		TokenData: codex.CodexTokenData{
			IDToken:      codexTestIDToken(t, email, accountID, plan),
			AccessToken:  "access",
			RefreshToken: "refresh",
			AccountID:    accountID,
			Email:        email,
			PlanType:     plan,
			Expire:       time.Now().Add(time.Hour).Format(time.RFC3339),
		},
		LastRefresh: time.Now().Format(time.RFC3339),
	}}
	router, authDir, start := startCodexDevice(t, svc)

	status := pollOAuthStatusUntilDone(t, router, start["state"].(string))
	digest := sha256.Sum256([]byte(accountID))
	wantID := codex.CredentialFileName(email, plan, hex.EncodeToString(digest[:])[:8], true)
	if status["status"] != "ok" || status["auth_id"] != wantID || status["saved"] != true {
		t.Fatalf("status = %v, want ok with auth_id %s", status, wantID)
	}
	raw, errRead := os.ReadFile(filepath.Join(authDir, wantID))
	if errRead != nil {
		t.Fatalf("read saved credential: %v", errRead)
	}
	var saved map[string]any
	if errUnmarshal := json.Unmarshal(raw, &saved); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	if saved["email"] != email || saved["account_id"] != accountID || saved["type"] != "codex" {
		t.Fatalf("saved credential fields: email=%v account_id=%v type=%v", saved["email"], saved["account_id"], saved["type"])
	}
}

func TestCodexDeviceFlowExpiredReportsHint(t *testing.T) {
	router, _, start := startCodexDevice(t, &codexDeviceTestService{waitErr: codex.ErrDeviceCodeExpired})
	status := pollOAuthStatusUntilDone(t, router, start["state"].(string))
	message, _ := status["error"].(string)
	if status["status"] != "error" || !strings.Contains(message, "expired") || !strings.Contains(message, "ChatGPT settings") {
		t.Fatalf("status = %v, want expiry error with the ChatGPT settings hint", status)
	}
}

func TestCodexDeviceFlowCancelStopsPolling(t *testing.T) {
	router, authDir, start := startCodexDevice(t, &codexDeviceTestService{block: true})
	state := start["state"].(string)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest(http.MethodDelete, "/v0/management/oauth-session?state="+state, nil))
	if body := decodeJSONBody(t, w); body["cancelled"] != true {
		t.Fatalf("cancel response = %v", body)
	}
	if IsOAuthSessionPending(state, "codex") {
		t.Fatal("session still pending after cancel")
	}
	entries, _ := os.ReadDir(authDir)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			t.Fatalf("cancelled device flow saved %s", entry.Name())
		}
	}
}

func TestBuiltinOAuthFlowsReportAuthID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	authDir := t.TempDir()
	claudeSvc := &targetedTestClaudeOAuthService{
		authDir:     authDir,
		email:       "local@example.com",
		accountUUID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
		orgUUID:     "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
	}
	origClaude := newClaudeOAuthService
	newClaudeOAuthService = func(*config.Config, string) claudeOAuthService { return claudeSvc }
	t.Cleanup(func() { newClaudeOAuthService = origClaude })
	origXAI := newXAIOAuthService
	newXAIOAuthService = func(*config.Config, string) xaiOAuthService {
		return &targetedTestXAIOAuthService{email: "x@x.test", subject: "sub-x", accessToken: "xai-access"}
	}
	t.Cleanup(func() { newXAIOAuthService = origXAI })

	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir, Port: 8317}, coreauth.NewManager(nil, nil, nil))
	router := gin.New()
	router.GET("/v0/management/anthropic-auth-url", h.RequestAnthropicToken)
	router.GET("/v0/management/xai-auth-url", h.RequestXAIToken)
	router.GET("/v8/management/oauth/status", h.GetAuthStatus)

	// Localhost Claude (its test double drops the callback file) and xAI device.
	for _, path := range []string{"/v0/management/anthropic-auth-url", "/v0/management/xai-auth-url"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("%s status = %d: %s", path, w.Code, w.Body.String())
		}
		state, _ := decodeJSONBody(t, w)["state"].(string)
		t.Cleanup(func() { CancelOAuthSession(state) })
		status := pollOAuthStatusUntilDone(t, router, state)
		authID, _ := status["auth_id"].(string)
		if status["status"] != "ok" || authID == "" || status["saved"] != true {
			t.Fatalf("%s completed status = %v, want ok with auth_id", path, status)
		}
		if _, errStat := os.Stat(filepath.Join(authDir, authID)); errStat != nil {
			t.Fatalf("%s auth_id %s is not a saved file: %v", path, authID, errStat)
		}
	}
}

func TestOAuthCallbackRejectedForDeviceSession(t *testing.T) {
	_, authDir, start := startCodexDevice(t, &codexDeviceTestService{block: true})
	state := start["state"].(string)
	h := NewHandlerWithoutConfigFilePath(&config.Config{AuthDir: authDir}, nil)
	callbackRouter := gin.New()
	callbackRouter.POST("/v0/management/oauth-callback", h.PostOAuthCallback)

	w := postJSON(callbackRouter, "/v0/management/oauth-callback", `{"provider":"codex","state":"`+state+`","code":"stray"}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "device code") {
		t.Fatalf("callback to device session = %d %s, want 409 device code error", w.Code, w.Body.String())
	}
	entries, _ := os.ReadDir(authDir)
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".oauth-") {
			t.Fatalf("callback file %s left behind for a device session", entry.Name())
		}
	}
	if !IsOAuthSessionPending(state, "codex") {
		t.Fatal("rejected callback should leave the device session pending")
	}
}
