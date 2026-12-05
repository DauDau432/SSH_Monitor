package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// Bản build dạng app (-H=windowsgui) không có cửa sổ console → log được giữ trong bộ nhớ
// và xem ở mục "Logs" trên menu.
const logBufferMax = 1000

type logLine struct {
	Seq  int64  `json:"seq"`
	Text string `json:"text"`
}

type logBuffer struct {
	mu    sync.Mutex
	seq   int64
	lines []logLine
}

var appLogs = &logBuffer{}

// Write — mỗi lần gọi log.Printf là một lần Write trọn một dòng
func (b *logBuffer) Write(p []byte) (int, error) {
	text := strings.TrimRight(string(p), "\r\n")
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	b.lines = append(b.lines, logLine{Seq: b.seq, Text: text})
	if len(b.lines) > 2*logBufferMax { // cắt theo lô để không phải copy mỗi dòng
		b.lines = append([]logLine(nil), b.lines[len(b.lines)-logBufferMax:]...)
	}
	return len(p), nil
}

// since — các dòng có seq > after (tối đa logBufferMax dòng mới nhất)
func (b *logBuffer) since(after int64) []logLine {
	b.mu.Lock()
	defer b.mu.Unlock()
	start := len(b.lines)
	for start > 0 && b.lines[start-1].Seq > after && len(b.lines)-start < logBufferMax {
		start--
	}
	return append([]logLine{}, b.lines[start:]...)
}

// handleLogs — GET /api/logs?after=<seq>
func (app *App) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpError(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"lines": appLogs.since(after)})
}
