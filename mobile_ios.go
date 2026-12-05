package main

import (
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
)

// startMobile — app Swift gọi khi mở: dataDir là thư mục Application Support của app,
// keyHex là khóa mã hóa 32 byte (hex) lấy từ Keychain. Trả về URL để WKWebView mở.
func startMobile(dataDir, keyHex string) (string, error) {
	log.SetOutput(io.MultiWriter(appLogs, os.Stderr))
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return "", fmt.Errorf("khóa mã hóa không hợp lệ")
	}
	dataKey = key

	// App iOS chạy tới khi hệ thống tắt hẳn → không cần hàm tắt
	appURL, _, err := startCore(filepath.Join(dataDir, DataFileName))
	return appURL, err
}
