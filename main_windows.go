package main

import (
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
)

func main() {
	// Không có console → log ghi vào bộ nhớ để xem ở mục Logs (vẫn in ra stderr khi chạy go run)
	log.SetOutput(io.MultiWriter(appLogs, os.Stderr))
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	// Mở app lần 2 → đưa cửa sổ đang chạy lên trước thay vì chạy thêm bản nữa
	if !acquireSingleInstance() {
		if !focusExistingWindow() {
			messageBox("SSH Monitor đang chạy.", windows.MB_OK|windows.MB_ICONINFORMATION)
		}
		return
	}

	configPath, err := getDataPath()
	if err != nil {
		fatal("Không xác định được thư mục AppData: %v", err)
	}
	// Bản cũ lưu servers.json chữ thường cạnh exe → chuyển sang kho mã hóa
	legacyPath := getLegacyConfigPath()
	if migrated, err := migrateLegacyConfig(legacyPath, configPath); err != nil {
		fatal("Chuyển dữ liệu từ %s thất bại: %v", legacyPath, err)
	} else if migrated {
		log.Printf("Đã chuyển dữ liệu từ %s sang %s (file cũ đổi tên thành %s.bak)", legacyPath, configPath, LegacyConfigFileName)
	}

	appURL, stop, err := startCore(configPath)
	if err != nil {
		fatal("%v", err)
	}

	w := newAppWindow(appURL, filepath.Dir(configPath))
	if w == nil {
		fatal("Không mở được cửa sổ app: máy thiếu Microsoft Edge WebView2 Runtime.\n\nTải tại: https://go.microsoft.com/fwlink/p/?LinkId=2124703")
	}

	// Ctrl+C khi chạy bằng go run → đóng cửa sổ, đi tiếp phần tắt bên dưới
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		w.Close()
	}()

	w.Run() // chạy tới khi đóng cửa sổ

	log.Println("Window closed, shutting down...")
	stop()
}
