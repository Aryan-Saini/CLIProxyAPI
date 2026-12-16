package management

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	"golang.org/x/sync/singleflight"
)

// Usage reads through api-call (Claude /api/oauth/usage, Codex wham/usage and reset credits) are
// shared by every management caller: each T3 Code client and dashboard polls them on its own,
// and Anthropic rate limits the usage endpoint per account (429 with Retry-After). Without a
// shared cache, more viewers mean more 429s, and every 429 shows as an error instead of numbers.
//
// Per (auth_index, url):
//   - a 2xx answer is reused for usageFreshTTL;
//   - concurrent misses share one upstream request;
//   - a 429 or 5xx (or a failed request) holds off upstream calls for Retry-After (429) or
//     usageErrorBackoff, and callers get the last 2xx answer instead, up to usageMaxStale old;
//   - any non-GET api-call for the same auth_index (redeeming a reset) drops the fresh answer.
//
// Every cached answer carries X-Hub-Usage-Cache: miss, hit or stale.
const (
	usageFreshTTL       = 60 * time.Second
	usageErrorBackoff   = 30 * time.Second
	usageDefault429Wait = 2 * time.Minute
	usageMax429Wait     = 15 * time.Minute
	usageMaxStale       = 6 * time.Hour
	usageCacheHeader    = "X-Hub-Usage-Cache"
)

var apiUsageCache = newUsageCache(time.Now)

// isUsageReadURL reports whether url is a provider usage read worth sharing. A var so tests can
// point it at a local server.
var isUsageReadURL = func(u *url.URL) bool {
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "api.anthropic.com":
		return u.Path == "/api/oauth/usage"
	case host == "chatgpt.com":
		return u.Path == "/backend-api/wham/usage" || u.Path == "/backend-api/wham/rate-limit-reset-credits"
	}
	return false
}

// usageReadKey returns the cache key for a cacheable usage read: a bodyless GET of a usage URL
// as a known credential (so the token, and therefore the answer, belongs to that account).
func usageReadKey(method, data, authIndex string, auth *coreauth.Auth, u *url.URL) (string, bool) {
	if method != http.MethodGet || data != "" || authIndex == "" || auth == nil || !isUsageReadURL(u) {
		return "", false
	}
	return authIndex + "\x00" + u.String(), true
}

type apiCallFailure struct {
	status  int
	message string
}

type usageEntry struct {
	authIndex    string
	good         *apiCallResponse // last 2xx answer
	goodAt       time.Time
	fresh        bool // good may be served without asking upstream (until goodAt+usageFreshTTL)
	lastErr      *apiCallResponse
	blockedUntil time.Time
}

type usageCache struct {
	now     func() time.Time
	mu      sync.Mutex
	entries map[string]*usageEntry
	flight  singleflight.Group
}

func newUsageCache(now func() time.Time) *usageCache {
	return &usageCache{now: now, entries: map[string]*usageEntry{}}
}

type usageResult struct {
	resp    apiCallResponse
	failure *apiCallFailure
}

// serve answers a usage read for key, calling fetch only when nothing cached may be used.
func (uc *usageCache) serve(key string, fetch func() (apiCallResponse, *apiCallFailure)) (apiCallResponse, *apiCallFailure) {
	if resp, ok := uc.cached(key); ok {
		return resp, nil
	}
	v, _, _ := uc.flight.Do(key, func() (any, error) {
		resp, failure := fetch()
		return uc.store(key, resp, failure), nil
	})
	r := v.(usageResult)
	return r.resp, r.failure
}

// cached returns a fresh answer, or during a backoff the last good (else last error) answer.
func (uc *usageCache) cached(key string) (apiCallResponse, bool) {
	uc.mu.Lock()
	defer uc.mu.Unlock()
	e := uc.entries[key]
	if e == nil {
		return apiCallResponse{}, false
	}
	now := uc.now()
	if e.good != nil && e.fresh && now.Sub(e.goodAt) < usageFreshTTL {
		return withCacheHeader(*e.good, "hit"), true
	}
	if now.Before(e.blockedUntil) {
		if e.good != nil && now.Sub(e.goodAt) < usageMaxStale {
			return withCacheHeader(*e.good, "stale"), true
		}
		if e.lastErr != nil {
			return withCacheHeader(*e.lastErr, "stale"), true
		}
	}
	return apiCallResponse{}, false
}

// store records an upstream outcome and returns what this round's callers should get.
func (uc *usageCache) store(key string, resp apiCallResponse, failure *apiCallFailure) usageResult {
	uc.mu.Lock()
	defer uc.mu.Unlock()
	e := uc.entries[key]
	if e == nil {
		e = &usageEntry{authIndex: key[:strings.IndexByte(key, 0)]}
		uc.entries[key] = e
	}
	now := uc.now()
	status := resp.StatusCode
	switch {
	case failure != nil && failure.status != http.StatusBadGateway:
		// Our own error (token refresh, bad request): nothing upstream to cache or back off from.
		return usageResult{failure: failure}
	case failure == nil && status >= 200 && status < 300:
		good := resp
		e.good, e.goodAt, e.fresh = &good, now, true
		e.lastErr, e.blockedUntil = nil, time.Time{}
		return usageResult{resp: withCacheHeader(resp, "miss")}
	case failure == nil && status == http.StatusTooManyRequests:
		e.blockedUntil = now.Add(retryAfter(http.Header(resp.Header)))
	case failure != nil || status >= 500:
		e.blockedUntil = now.Add(usageErrorBackoff)
	default:
		// Other 4xx (401: login cancelled) must reach the caller as is, every time.
		return usageResult{resp: withCacheHeader(resp, "miss")}
	}
	if failure == nil {
		errResp := resp
		e.lastErr = &errResp
	}
	if e.good != nil && now.Sub(e.goodAt) < usageMaxStale {
		return usageResult{resp: withCacheHeader(*e.good, "stale")}
	}
	if failure != nil {
		return usageResult{failure: failure}
	}
	return usageResult{resp: withCacheHeader(resp, "miss")}
}

// invalidate makes the next usage read for authIndex go upstream (stale fallback is kept).
func (uc *usageCache) invalidate(authIndex string) {
	uc.mu.Lock()
	defer uc.mu.Unlock()
	for _, e := range uc.entries {
		if e.authIndex == authIndex {
			e.fresh = false
			e.blockedUntil = time.Time{}
		}
	}
}

// retryAfter reads a Retry-After in seconds, clamped; usageDefault429Wait when absent.
func retryAfter(h http.Header) time.Duration {
	secs, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))
	if err != nil || secs <= 0 {
		return usageDefault429Wait
	}
	return min(time.Duration(secs)*time.Second, usageMax429Wait)
}

// withCacheHeader copies resp with its headers cloned and the cache marker set.
func withCacheHeader(resp apiCallResponse, state string) apiCallResponse {
	h := http.Header(resp.Header).Clone()
	if h == nil {
		h = http.Header{}
	}
	h.Set(usageCacheHeader, state)
	resp.Header = h
	return resp
}
