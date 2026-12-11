package management

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"

	"github.com/MoeForge/moego/json"
	"github.com/gin-gonic/gin"
)

// scoreboardFileEnv overrides where the dashboard Scoreboard reads its data (my-changes).
const scoreboardFileEnv = "CLIPROXY_SCOREBOARD_FILE"

// scoreboardFile is the JSON file hub-devices rewrites after every usage collect on dragon:
// requests and tokens per day, person (client key label) and model. Labels only, no keys.
func scoreboardFile() string {
	if path := os.Getenv(scoreboardFileEnv); path != "" {
		return path
	}
	home, errHome := os.UserHomeDir()
	if errHome != nil {
		return ""
	}
	return filepath.Join(home, ".local", "state", "hub-devices", "scoreboard.json")
}

// GetScoreboard serves the per-person usage file for the dashboard's Scoreboard page as is.
// 404 when no collector has written it on this host, 503 when it can't be read or parsed.
func (h *Handler) GetScoreboard(c *gin.Context) {
	path := scoreboardFile()
	if path == "" {
		c.JSON(http.StatusNotFound, gin.H{"error": "scoreboard not configured"})
		return
	}
	raw, errRead := os.ReadFile(path)
	if errors.Is(errRead, fs.ErrNotExist) {
		c.JSON(http.StatusNotFound, gin.H{"error": "scoreboard not configured"})
		return
	}
	if errRead != nil || !json.Valid(raw) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "scoreboard unavailable"})
		return
	}
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/json; charset=utf-8", raw)
}
