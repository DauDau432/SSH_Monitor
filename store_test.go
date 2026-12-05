package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// File lưu trên đĩa không được chứa dữ liệu thô (host, mật khẩu)
func TestSaveConfigEncrypted(t *testing.T) {
	path := filepath.Join(t.TempDir(), DataFileName)
	app := NewApp(path)
	app.config.Servers = []ServerConfig{{ID: "1", Host: "203.0.113.7", Port: 22, Password: "SieuBiMat123"}}
	if err := app.SaveConfig(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"203.0.113.7", "SieuBiMat123", "servers"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Fatalf("file lưu lộ %q dạng thô", s)
		}
	}
	app2 := NewApp(path)
	if err := app2.LoadConfig(); err != nil {
		t.Fatal(err)
	}
	if got := app2.config.Servers; len(got) != 1 || got[0].Password != "SieuBiMat123" {
		t.Fatalf("đọc lại sai: %+v", got)
	}
}

func TestMigrateLegacyConfig(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "servers.json")
	data := filepath.Join(dir, "appdata", DataFileName)
	if err := os.WriteFile(legacy, []byte(`{"servers":[{"id":"1","host":"1.2.3.4","port":22}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	migrated, err := migrateLegacyConfig(legacy, data)
	if err != nil || !migrated {
		t.Fatalf("migrated=%v err=%v", migrated, err)
	}
	if fileExists(legacy) || !fileExists(legacy+".bak") {
		t.Fatal("servers.json phải được đổi tên thành servers.json.bak")
	}
	app := NewApp(data)
	if err := app.LoadConfig(); err != nil || len(app.config.Servers) != 1 || app.config.Servers[0].Host != "1.2.3.4" {
		t.Fatalf("đọc dữ liệu đã chuyển: err=%v servers=%+v", err, app.config.Servers)
	}

	// Chạy lần nữa (data.bin đã có) → không làm gì
	if migrated, err := migrateLegacyConfig(legacy, data); err != nil || migrated {
		t.Fatalf("lần 2: migrated=%v err=%v", migrated, err)
	}
}

// servers.json hỏng → báo lỗi, không tạo data.bin, không đổi tên file cũ
func TestMigrateLegacyConfigInvalidJSON(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "servers.json")
	data := filepath.Join(dir, DataFileName)
	if err := os.WriteFile(legacy, []byte(`{"servers": [,]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := migrateLegacyConfig(legacy, data); err == nil {
		t.Fatal("JSON hỏng phải trả lỗi")
	}
	if !fileExists(legacy) || fileExists(data) {
		t.Fatal("không được đụng vào file khi JSON hỏng")
	}
}
