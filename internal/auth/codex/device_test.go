package codex

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/json"
)

// deviceTestServer serves the device and token endpoints. Every request the
// CodexAuth makes, whatever its host, is routed to it by path.
func deviceTestServer(t *testing.T, handler http.HandlerFunc) *CodexAuth {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	target, errParse := url.Parse(server.URL)
	if errParse != nil {
		t.Fatal(errParse)
	}
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		routed := req.Clone(req.Context())
		routed.URL.Scheme = target.Scheme
		routed.URL.Host = target.Host
		routed.Host = target.Host
		return http.DefaultTransport.RoundTrip(routed)
	})
	return &CodexAuth{httpClient: &http.Client{Transport: transport}}
}

func testIDToken(t *testing.T, email, accountID, plan string) string {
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

func TestDeviceFlowHappyPath(t *testing.T) {
	var polls atomic.Int32
	var exchangeForm url.Values
	auth := deviceTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/api/accounts/deviceauth/usercode":
			if !strings.Contains(string(body), `"client_id":"`+ClientID+`"`) {
				t.Errorf("usercode body = %s, want client_id", body)
			}
			_, _ = io.WriteString(w, `{"device_auth_id":"dev-1","user_code":"ABCD-1234","interval":"1"}`)
		case "/api/accounts/deviceauth/token":
			if !strings.Contains(string(body), `"device_auth_id":"dev-1"`) || !strings.Contains(string(body), `"user_code":"ABCD-1234"`) {
				t.Errorf("poll body = %s", body)
			}
			if polls.Add(1) < 3 {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":{"code":"deviceauth_authorization_pending"}}`)
				return
			}
			_, _ = io.WriteString(w, `{"authorization_code":"auth-code","code_verifier":"verifier","code_challenge":"challenge"}`)
		case "/oauth/token":
			exchangeForm, _ = url.ParseQuery(string(body))
			resp, _ := json.Marshal(map[string]any{
				"access_token":  "access",
				"refresh_token": "refresh",
				"id_token":      testIDToken(t, "user@example.com", "acct-1", "plus"),
				"expires_in":    3600,
			})
			_, _ = w.Write(resp)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusTeapot)
		}
	})

	device, errRequest := auth.RequestDeviceCode(t.Context())
	if errRequest != nil {
		t.Fatalf("RequestDeviceCode() error = %v", errRequest)
	}
	if device.UserCode != "ABCD-1234" || device.DeviceAuthID != "dev-1" || device.Interval != time.Second {
		t.Fatalf("device = %+v", device)
	}
	if got := device.ExpiresIn(time.Now()); got < 890 || got > 900 {
		t.Fatalf("ExpiresIn = %d, want about 900", got)
	}
	device.Interval = 10 * time.Millisecond

	bundle, errWait := auth.WaitForDeviceAuthorization(t.Context(), device)
	if errWait != nil {
		t.Fatalf("WaitForDeviceAuthorization() error = %v", errWait)
	}
	if polls.Load() != 3 {
		t.Fatalf("polls = %d, want 3", polls.Load())
	}
	if got := exchangeForm.Get("redirect_uri"); got != DeviceRedirectURI {
		t.Fatalf("exchange redirect_uri = %q, want %q", got, DeviceRedirectURI)
	}
	if exchangeForm.Get("code") != "auth-code" || exchangeForm.Get("code_verifier") != "verifier" || exchangeForm.Get("grant_type") != "authorization_code" {
		t.Fatalf("exchange form = %v", exchangeForm)
	}
	if bundle.TokenData.Email != "user@example.com" || bundle.TokenData.AccountID != "acct-1" || bundle.TokenData.PlanType != "plus" {
		t.Fatalf("bundle token data = %+v", bundle.TokenData)
	}
}

func TestDeviceFlowExpiresWhilePending(t *testing.T) {
	var polls atomic.Int32
	auth := deviceTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		polls.Add(1)
		// 404 is also "keep waiting".
		w.WriteHeader(http.StatusNotFound)
	})
	device := &DeviceCode{
		DeviceAuthID: "dev-1",
		UserCode:     "ABCD-1234",
		Interval:     20 * time.Millisecond,
		ExpiresAt:    time.Now().Add(150 * time.Millisecond),
	}
	_, errWait := auth.WaitForDeviceAuthorization(t.Context(), device)
	if !errors.Is(errWait, ErrDeviceCodeExpired) {
		t.Fatalf("error = %v, want ErrDeviceCodeExpired", errWait)
	}
	if polls.Load() < 2 {
		t.Fatalf("polls = %d, want at least 2", polls.Load())
	}
}

func TestDeviceFlowUnexpectedStatusFails(t *testing.T) {
	auth := deviceTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"bad"}`)
	})
	device := &DeviceCode{DeviceAuthID: "d", UserCode: "u", Interval: time.Millisecond, ExpiresAt: time.Now().Add(time.Minute)}
	_, errWait := auth.PollDeviceAuthorization(t.Context(), device)
	if errWait == nil || errors.Is(errWait, ErrDeviceCodeExpired) || !strings.Contains(errWait.Error(), "status 400") {
		t.Fatalf("error = %v, want status 400 failure", errWait)
	}
}

func TestRequestDeviceCodeUnavailable(t *testing.T) {
	auth := deviceTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	if _, errRequest := auth.RequestDeviceCode(t.Context()); !errors.Is(errRequest, ErrDeviceCodeUnavailable) {
		t.Fatalf("error = %v, want ErrDeviceCodeUnavailable", errRequest)
	}
}

func TestDeviceFlowStopsOnCancel(t *testing.T) {
	auth := deviceTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	device := &DeviceCode{DeviceAuthID: "d", UserCode: "u", Interval: time.Hour, ExpiresAt: time.Now().Add(time.Hour)}
	done := make(chan error, 1)
	cancelCtx, cancelPoll := context.WithCancel(t.Context())
	go func() {
		_, errPoll := auth.PollDeviceAuthorization(cancelCtx, device)
		done <- errPoll
	}()
	time.Sleep(50 * time.Millisecond)
	cancelPoll()
	select {
	case errPoll := <-done:
		if errPoll == nil {
			t.Fatal("expected an error after cancel")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("poll did not stop after cancel")
	}
}

func TestParseDevicePollInterval(t *testing.T) {
	cases := map[string]time.Duration{
		``:      5 * time.Second,
		`"7"`:   7 * time.Second,
		`3`:     3 * time.Second,
		`"0"`:   5 * time.Second,
		`"abc"`: 5 * time.Second,
	}
	for raw, want := range cases {
		if got := ParseDevicePollInterval(json.RawMessage(raw)); got != want {
			t.Errorf("ParseDevicePollInterval(%q) = %s, want %s", raw, got, want)
		}
	}
}
