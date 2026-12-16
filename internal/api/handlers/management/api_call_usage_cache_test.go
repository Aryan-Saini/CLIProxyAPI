package management

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type usageClock struct{ t time.Time }

func (c *usageClock) now() time.Time { return c.t }

func usageResp(status int, body string, header http.Header) func() (apiCallResponse, *apiCallFailure) {
	return func() (apiCallResponse, *apiCallFailure) {
		return apiCallResponse{StatusCode: status, Header: header, Body: body}, nil
	}
}

func TestUsageCacheServesFreshThenRefetches(t *testing.T) {
	clock := &usageClock{t: time.Unix(1_000_000, 0)}
	uc := newUsageCache(clock.now)
	var calls int
	fetch := func() (apiCallResponse, *apiCallFailure) {
		calls++
		return apiCallResponse{StatusCode: 200, Body: "ok"}, nil
	}
	key := "idx\x00https://api.anthropic.com/api/oauth/usage"

	r, _ := uc.serve(key, fetch)
	if r.Header[usageCacheHeader][0] != "miss" || calls != 1 {
		t.Fatalf("first read: state %v calls %d", r.Header[usageCacheHeader], calls)
	}
	clock.t = clock.t.Add(30 * time.Second)
	r, _ = uc.serve(key, fetch)
	if r.Header[usageCacheHeader][0] != "hit" || calls != 1 {
		t.Fatalf("within TTL: state %v calls %d", r.Header[usageCacheHeader], calls)
	}
	clock.t = clock.t.Add(31 * time.Second)
	uc.serve(key, fetch)
	if calls != 2 {
		t.Fatalf("after TTL: calls %d, want 2", calls)
	}
}

func TestUsageCacheSharesConcurrentFetch(t *testing.T) {
	uc := newUsageCache(time.Now)
	var calls atomic.Int32
	release := make(chan struct{})
	fetch := func() (apiCallResponse, *apiCallFailure) {
		calls.Add(1)
		<-release
		return apiCallResponse{StatusCode: 200, Body: "ok"}, nil
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); uc.serve("idx\x00u", fetch) }()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("upstream calls = %d, want 1", n)
	}
}

func TestUsageCache429ServesStaleAndHoldsOff(t *testing.T) {
	clock := &usageClock{t: time.Unix(1_000_000, 0)}
	uc := newUsageCache(clock.now)
	key := "idx\x00u"
	uc.serve(key, usageResp(200, "good", nil))

	clock.t = clock.t.Add(2 * time.Minute)
	limited := usageResp(429, "limited", http.Header{"Retry-After": {"164"}})
	r, _ := uc.serve(key, limited)
	if r.StatusCode != 200 || r.Body != "good" || r.Header[usageCacheHeader][0] != "stale" {
		t.Fatalf("on 429 got %d %q %v, want last good marked stale", r.StatusCode, r.Body, r.Header)
	}

	var calls int
	counting := func() (apiCallResponse, *apiCallFailure) { calls++; return limited() }
	clock.t = clock.t.Add(100 * time.Second)
	if r, _ = uc.serve(key, counting); calls != 0 || r.Body != "good" {
		t.Fatalf("inside Retry-After: calls %d body %q", calls, r.Body)
	}
	clock.t = clock.t.Add(65 * time.Second)
	uc.serve(key, counting)
	if calls != 1 {
		t.Fatalf("after Retry-After: calls %d, want 1", calls)
	}
}

func TestUsageCache429WithoutGoodPassesThrough(t *testing.T) {
	uc := newUsageCache(time.Now)
	r, f := uc.serve("idx\x00u", usageResp(429, "limited", nil))
	if f != nil || r.StatusCode != 429 {
		t.Fatalf("got %d %v, want the 429", r.StatusCode, f)
	}
}

func TestUsageCache401IsNeverCachedOrHidden(t *testing.T) {
	uc := newUsageCache(time.Now)
	key := "idx\x00u"
	uc.serve(key, usageResp(200, "good", nil))
	uc.invalidate("idx")
	r, _ := uc.serve(key, usageResp(401, "login cancelled", nil))
	if r.StatusCode != 401 {
		t.Fatalf("got %d, want 401 passed through", r.StatusCode)
	}
}

func TestUsageCacheInvalidateForcesRefetch(t *testing.T) {
	uc := newUsageCache(time.Now)
	var calls int
	fetch := func() (apiCallResponse, *apiCallFailure) { calls++; return apiCallResponse{StatusCode: 200}, nil }
	uc.serve("a\x00u", fetch)
	uc.serve("b\x00u", fetch)
	uc.invalidate("a")
	uc.serve("a\x00u", fetch)
	uc.serve("b\x00u", fetch)
	if calls != 3 {
		t.Fatalf("calls = %d, want 3 (only account a refetched)", calls)
	}
}
