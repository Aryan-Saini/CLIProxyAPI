package management

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
)

func serveScoreboard(t *testing.T) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(rec)
	ginCtx.Request = httptest.NewRequest(http.MethodGet, "/v8/management/observability/scoreboard", nil)
	(&Handler{}).GetScoreboard(ginCtx)
	return rec
}

func TestGetScoreboardServesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scoreboard.json")
	body := `{"version":1,"rows":[]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(scoreboardFileEnv, path)

	rec := serveScoreboard(t)
	if rec.Code != http.StatusOK || rec.Body.String() != body {
		t.Fatalf("got %d %q, want 200 %q", rec.Code, rec.Body.String(), body)
	}
}

func TestGetScoreboardMissingAndInvalid(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(scoreboardFileEnv, filepath.Join(dir, "missing.json"))
	if rec := serveScoreboard(t); rec.Code != http.StatusNotFound {
		t.Fatalf("missing file: got %d, want 404", rec.Code)
	}

	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(scoreboardFileEnv, bad)
	if rec := serveScoreboard(t); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("invalid file: got %d, want 503", rec.Code)
	}
}
