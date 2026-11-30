package claude

import (
	"io"
	"net/http"
	"net/url"
	"testing"
)

func TestGenerateAuthURLWithManualRedirect(t *testing.T) {
	auth := &ClaudeAuth{}
	authURL, state, errGenerate := auth.GenerateAuthURLWithRedirect("manual-state", &PKCECodes{CodeChallenge: "challenge"}, ManualRedirectURI)
	if errGenerate != nil {
		t.Fatalf("GenerateAuthURLWithRedirect() error = %v", errGenerate)
	}
	if state != "manual-state" {
		t.Fatalf("state = %q, want manual-state", state)
	}
	parsed, errParse := url.Parse(authURL)
	if errParse != nil {
		t.Fatalf("parse auth URL: %v", errParse)
	}
	if got := parsed.Scheme + "://" + parsed.Host + parsed.Path; got != AuthURL {
		t.Fatalf("auth endpoint = %q, want %q", got, AuthURL)
	}
	query := parsed.Query()
	want := map[string]string{
		"code":                  "true",
		"client_id":             ClientID,
		"response_type":         "code",
		"redirect_uri":          ManualRedirectURI,
		"code_challenge":        "challenge",
		"code_challenge_method": "S256",
		"state":                 "manual-state",
	}
	for key, value := range want {
		if got := query.Get(key); got != value {
			t.Errorf("%s = %q, want %q", key, got, value)
		}
	}

	// The default flow still uses the localhost callback.
	defaultURL, _, _ := auth.GenerateAuthURL("manual-state", &PKCECodes{CodeChallenge: "challenge"})
	parsedDefault, _ := url.Parse(defaultURL)
	if got := parsedDefault.Query().Get("redirect_uri"); got != RedirectURI {
		t.Fatalf("default redirect_uri = %q, want %q", got, RedirectURI)
	}
}

func TestExchangeCodeForTokensWithManualRedirect(t *testing.T) {
	var tokenBody []byte
	auth := &ClaudeAuth{
		httpClient: &http.Client{
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				switch req.URL.String() {
				case TokenURL:
					body, errRead := io.ReadAll(req.Body)
					if errRead != nil {
						t.Fatal(errRead)
					}
					tokenBody = body
					return jsonResponse(req, `{"access_token":"access","refresh_token":"refresh","expires_in":28800,"account":{"uuid":"u","email_address":"user@example.com"}}`), nil
				default:
					return &http.Response{StatusCode: http.StatusNotFound, Body: http.NoBody, Header: make(http.Header), Request: req}, nil
				}
			}),
		},
	}

	// A pasted "code#state" is split; the fragment state is what gets sent.
	_, errExchange := auth.ExchangeCodeForTokensWithRedirect(t.Context(), "pasted-code#pasted-state", "session-state", &PKCECodes{CodeVerifier: "verifier"}, ManualRedirectURI)
	if errExchange != nil {
		t.Fatalf("ExchangeCodeForTokensWithRedirect() error = %v", errExchange)
	}
	wantBody := `{"grant_type":"authorization_code","code":"pasted-code","redirect_uri":"` + ManualRedirectURI + `","client_id":"` + ClientID + `","code_verifier":"verifier","state":"pasted-state"}`
	if got := string(tokenBody); got != wantBody {
		t.Fatalf("exchange body = %q, want %q", got, wantBody)
	}
}
