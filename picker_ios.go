package main

import "net/http"

// handlePickFile — iOS không có hộp thoại chọn file kiểu Windows; trang dùng /api/upload-key thay thế
func (app *App) handlePickFile(w http.ResponseWriter, r *http.Request) {
	httpError(w, "Không hỗ trợ trên iOS", http.StatusNotImplemented)
}
