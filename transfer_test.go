package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleTransfer() transferPayload {
	return transferPayload{
		Groups:  []string{"Default", "HN"},
		Proxies: []ProxyConfig{{ID: "7", Type: "socks5", Host: "192.0.2.50", Port: 1080}},
		Servers: []transferServer{
			{ServerConfig: ServerConfig{ID: "1", Label: "a", Host: "192.0.2.1", Port: 22, User: "root", Password: "pw1", Group: "HN", ProxyID: "7"}},
			{ServerConfig: ServerConfig{ID: "2", Label: "b", Host: "192.0.2.2", Port: 2222, User: "admin", Group: "hn"}, KeyData: "-----BEGIN KEY-----\nabc\n"},
		},
	}
}

func TestTransferRoundTrip(t *testing.T) {
	for _, pw := range []string{"", "mat-khau"} {
		code, err := encodeTransfer(sampleTransfer(), pw)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(code, transferPrefix) || strings.Contains(code, "192.0.2") {
			t.Fatalf("mã không đúng định dạng/lộ dữ liệu: %s", code)
		}
		// Dán qua chat hay bị chèn xuống dòng/khoảng trắng
		wrapped := code[:20] + "\n  " + code[20:] + "\n"
		p, err := decodeTransfer(wrapped, pw)
		if err != nil {
			t.Fatalf("pw=%q: %v", pw, err)
		}
		if len(p.Servers) != 2 || p.Servers[0].Password != "pw1" || p.Servers[1].KeyData == "" {
			t.Fatalf("pw=%q: dữ liệu sai %+v", pw, p)
		}
	}
}

func TestTransferPasswordErrors(t *testing.T) {
	code, _ := encodeTransfer(sampleTransfer(), "dung")
	if _, err := decodeTransfer(code, ""); !errors.Is(err, errNeedPassword) {
		t.Fatalf("không mật khẩu: err = %v", err)
	}
	if _, err := decodeTransfer(code, "sai"); !errors.Is(err, errWrongPassword) {
		t.Fatalf("sai mật khẩu: err = %v", err)
	}
	if _, err := decodeTransfer(code[:len(code)-5], "dung"); err == nil {
		t.Fatal("mã bị cắt phải báo lỗi")
	}
	if _, err := decodeTransfer("abc", ""); !errors.Is(err, errBadCode) {
		t.Fatalf("mã rác: err = %v", err)
	}
}

func TestImportPayloadMerge(t *testing.T) {
	app := NewApp(filepath.Join(t.TempDir(), DataFileName))
	defer app.StopAllAgents()
	app.config.Groups = []string{"Default", "HN"}
	app.config.Servers = []ServerConfig{{ID: "1", Host: "192.0.2.1", Port: 22, User: "root", Group: "Default"}}

	sum, err := app.importPayload(sampleTransfer())
	if err != nil {
		t.Fatal(err)
	}
	if sum.ServersAdded != 1 || sum.Duplicates != 1 || sum.ProxiesAdded != 1 || sum.GroupsAdded != 0 {
		t.Fatalf("summary = %+v", sum)
	}
	if len(app.config.Servers) != 2 {
		t.Fatalf("servers = %+v", app.config.Servers)
	}
	s := app.config.Servers[1]
	if s.ID == app.config.Servers[0].ID {
		t.Fatal("ID trùng")
	}
	if s.Group != "HN" {
		t.Fatalf("cụm phải khớp cụm có sẵn (không phân biệt hoa thường), got %q", s.Group)
	}
	// Key được lưu mã hóa, đọc lại qua readKeyFile ra đúng nội dung
	raw, err := os.ReadFile(s.KeyPath)
	if err != nil || strings.Contains(string(raw), "BEGIN KEY") {
		t.Fatalf("file key phải tồn tại và không ở dạng thô (err=%v)", err)
	}
	if key, err := readKeyFile(s.KeyPath); err != nil || string(key) != "-----BEGIN KEY-----\nabc\n" {
		t.Fatalf("readKeyFile = %q, %v", key, err)
	}

	// Xuất lại từ app → key đi kèm dạng nội dung, không phải đường dẫn
	p, err := app.buildExportPayload()
	if err != nil {
		t.Fatal(err)
	}
	if p.Servers[1].KeyData == "" || p.Servers[1].KeyPath != "" {
		t.Fatalf("export key: %+v", p.Servers[1])
	}

	// Nhập lại lần nữa → toàn bộ trùng, proxy dùng lại, không thêm gì
	sum, err = app.importPayload(sampleTransfer())
	if err != nil || sum.ServersAdded != 0 || sum.ProxiesAdded != 0 || len(app.config.Proxies) != 1 {
		t.Fatalf("nhập lại: sum=%+v err=%v proxies=%d", sum, err, len(app.config.Proxies))
	}
}
