// ===========================================================================
// SSH Monitor — Kho dữ liệu mã hóa
// Toàn bộ server/group/proxy lưu trong data.bin, mã hóa bằng protectData:
// Windows dùng DPAPI (store_windows.go), iOS dùng AES-GCM với khóa trong Keychain
// (store_ios.go). Mở file chỉ thấy ký tự rác, copy sang máy khác cũng không giải mã được.
// ===========================================================================

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

const (
	AppDataDirName = "SSH Monitor"
	DataFileName   = "data.bin"
)

// dataMagic — Đầu file data.bin, để nhận ra file của app (và phiên bản định dạng)
var dataMagic = []byte("SSHM-DATA1\n")

// getDataPath — %APPDATA%\SSH Monitor\data.bin
func getDataPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, AppDataDirName, DataFileName), nil
}

// encodeConfig — ConfigFile → JSON → mã hóa, kèm magic ở đầu
func encodeConfig(cfg ConfigFile) ([]byte, error) {
	plain, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	sealed, err := protectData(plain)
	if err != nil {
		return nil, fmt.Errorf("mã hóa dữ liệu: %w", err)
	}
	return append(append([]byte{}, dataMagic...), sealed...), nil
}

// decodeConfig — Ngược lại của encodeConfig
func decodeConfig(data []byte) (ConfigFile, error) {
	var cfg ConfigFile
	if !bytes.HasPrefix(data, dataMagic) {
		return cfg, fmt.Errorf("không phải file dữ liệu SSH Monitor")
	}
	plain, err := unprotectData(data[len(dataMagic):])
	if err != nil {
		return cfg, fmt.Errorf("không giải mã được dữ liệu (file của tài khoản/máy khác?): %w", err)
	}
	if err := json.Unmarshal(plain, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	return cfg, nil
}

// writeFileAtomic — Ghi file tạm rồi rename để không bao giờ để lại file bị cụt
func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// migrateLegacyConfig — Lần đầu chạy bản mới: chuyển servers.json (chữ thường)
// sang data.bin mã hóa, rồi đổi tên file cũ thành servers.json.bak.
// Không làm gì nếu data.bin đã có hoặc không có servers.json.
// JSON hỏng → trả lỗi và không đụng vào file nào.
func migrateLegacyConfig(legacyPath, dataPath string) (bool, error) {
	if _, err := os.Stat(dataPath); err == nil {
		return false, nil
	}
	raw, err := os.ReadFile(legacyPath)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var cfg ConfigFile
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return false, fmt.Errorf("parse %s: %w", legacyPath, err)
	}
	data, err := encodeConfig(cfg)
	if err != nil {
		return false, err
	}
	if err := writeFileAtomic(dataPath, data); err != nil {
		return false, err
	}
	if err := os.Rename(legacyPath, legacyPath+".bak"); err != nil {
		return true, fmt.Errorf("đã chuyển dữ liệu nhưng không đổi tên được %s: %w", legacyPath, err)
	}
	return true, nil
}
