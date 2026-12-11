package management

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// my-changes: failed requests are still written as error-*.log while request logging is on, so
// the list must not be empty then.
func TestGetRequestErrorLogsListsWithRequestLogOn(t *testing.T) {
	dir := t.TempDir()
	h := newLogsTestHandler(dir, true)
	h.cfg.RequestLog = true
	for _, name := range []string{"error-v1-messages-2026-12-11T010000-aaaa.log", "v1-messages-2026-12-11T010000-bbbb.log"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/v8/management/observability/logs/errors", nil)
	h.GetRequestErrorLogs(c)

	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "error-v1-messages") || strings.Contains(body, "bbbb") {
		t.Fatalf("got %d %s, want only the error file", rec.Code, body)
	}
}
