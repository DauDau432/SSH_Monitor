// ===========================================================================
// SSH Monitor — Nhập / Xuất dữ liệu
// Xuất toàn bộ server/cụm/proxy (kèm nội dung file SSH key) thành 1 mã dạng
// "SSHM1:..." để dán hoặc lưu file .sshm, mang sang máy khác nhập vào.
//   - Có mật khẩu: khóa AES-256-GCM sinh từ mật khẩu bằng Argon2id → không có
//     mật khẩu thì không đọc được.
//   - Để trống mật khẩu: vẫn mã hóa nhưng khóa nằm sẵn trong app (mã nguồn mở)
//     → chỉ chống nhìn trộm, ai có app/mã nguồn đều giải được.
// ===========================================================================

package main

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	transferPrefix   = "SSHM1:"
	transferNoPass   = 0
	transferWithPass = 1
	transferMaxSize  = 64 << 20 // giới hạn dữ liệu sau giải nén
)

var (
	errNeedPassword  = errors.New("mã này có mật khẩu, hãy nhập mật khẩu")
	errWrongPassword = errors.New("sai mật khẩu")
	errBadCode       = errors.New("mã không hợp lệ hoặc bị thiếu/hỏng")
)

// keyFileMagic — Đầu file SSH key do app tự lưu (đã mã hóa) khi nhập dữ liệu
var keyFileMagic = []byte("SSHM-KEY1\n")

type transferServer struct {
	ServerConfig
	KeyData string `json:"key_data,omitempty"` // nội dung file key (thay cho key_path)
}

type transferPayload struct {
	Groups  []string         `json:"groups"`
	Servers []transferServer `json:"servers"`
	Proxies []ProxyConfig    `json:"proxies"`
}

type transferSummary struct {
	Servers       int  `json:"servers"`
	Duplicates    int  `json:"duplicates"` // server đã có (trùng host + port + user) → bỏ qua
	Groups        int  `json:"groups"`
	Proxies       int  `json:"proxies"`
	ServersAdded  int  `json:"servers_added,omitempty"`
	GroupsAdded   int  `json:"groups_added,omitempty"`
	ProxiesAdded  int  `json:"proxies_added,omitempty"`
	NeedsPassword bool `json:"needs_password,omitempty"`
}

// ========================== Mã hóa ==========================

func transferKey(flag byte, salt []byte, password string) []byte {
	if flag == transferNoPass {
		k := sha256.Sum256([]byte("SSH Monitor transfer v1"))
		return k[:]
	}
	return argon2.IDKey([]byte(password), salt, 1, 64*1024, 4, 32)
}

// encodeTransfer — payload → JSON → gzip → AES-GCM → "SSHM1:" + base64url
func encodeTransfer(p transferPayload, password string) (string, error) {
	plain, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	var zbuf bytes.Buffer
	zw := gzip.NewWriter(&zbuf)
	zw.Write(plain)
	if err := zw.Close(); err != nil {
		return "", err
	}

	header := []byte{transferNoPass}
	var salt []byte
	if password != "" {
		salt = make([]byte, 16)
		rand.Read(salt)
		header = append([]byte{transferWithPass}, salt...)
	}
	gcm, err := newGCM(transferKey(header[0], salt, password))
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)
	out := append(append(header, nonce...), gcm.Seal(nil, nonce, zbuf.Bytes(), header)...)
	return transferPrefix + base64.RawURLEncoding.EncodeToString(out), nil
}

// decodeTransfer — Ngược lại của encodeTransfer
func decodeTransfer(code, password string) (transferPayload, error) {
	var p transferPayload
	// Bỏ mọi khoảng trắng/xuống dòng (mã dán qua chat hay bị ngắt dòng)
	code = strings.Join(strings.Fields(code), "")
	if !strings.HasPrefix(code, transferPrefix) {
		return p, errBadCode
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(code[len(transferPrefix):], "="))
	if err != nil || len(raw) < 1 {
		return p, errBadCode
	}
	flag, hlen := raw[0], 1
	var salt []byte
	switch flag {
	case transferNoPass:
	case transferWithPass:
		if password == "" {
			return p, errNeedPassword
		}
		hlen = 17
		if len(raw) < hlen {
			return p, errBadCode
		}
		salt = raw[1:hlen]
	default:
		return p, errBadCode
	}
	gcm, err := newGCM(transferKey(flag, salt, password))
	if err != nil {
		return p, err
	}
	if len(raw) < hlen+gcm.NonceSize() {
		return p, errBadCode
	}
	nonce := raw[hlen : hlen+gcm.NonceSize()]
	zdata, err := gcm.Open(nil, nonce, raw[hlen+gcm.NonceSize():], raw[:hlen])
	if err != nil {
		if flag == transferWithPass {
			return p, errWrongPassword
		}
		return p, errBadCode
	}
	zr, err := gzip.NewReader(bytes.NewReader(zdata))
	if err != nil {
		return p, errBadCode
	}
	plain, err := io.ReadAll(io.LimitReader(zr, transferMaxSize))
	if err != nil {
		return p, errBadCode
	}
	if err := json.Unmarshal(plain, &p); err != nil {
		return p, errBadCode
	}
	return p, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// ========================== SSH key file ==========================

// readKeyFile — Đọc file SSH key; file do app lưu (mã hóa) thì giải mã
func readKeyFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(data, keyFileMagic) {
		return data, err
	}
	return unprotectData(data[len(keyFileMagic):])
}

// writeImportedKey — Lưu key nhận được vào <thư mục dữ liệu>/keys/<id>.key (mã hóa)
func (app *App) writeImportedKey(serverID, keyData string) (string, error) {
	sealed, err := protectData([]byte(keyData))
	if err != nil {
		return "", err
	}
	path := filepath.Join(filepath.Dir(app.configPath), "keys", serverID+".key")
	return path, writeFileAtomic(path, append(append([]byte{}, keyFileMagic...), sealed...))
}

// handleUploadKey — POST /api/upload-key {"content": "..."}
// Bản iOS không có hộp thoại chọn file kiểu Windows: trang đọc file key bằng <input type=file>
// rồi gửi nội dung lên đây để lưu mã hóa trong keys/, trả về đường dẫn để điền vào ô key.
func (app *App) handleUploadKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content string `json:"content"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || strings.TrimSpace(req.Content) == "" {
		httpError(w, "File key rỗng hoặc không đọc được", http.StatusBadRequest)
		return
	}
	id := make([]byte, 8)
	rand.Read(id)
	path, err := app.writeImportedKey(fmt.Sprintf("upload-%x", id), req.Content)
	if err != nil {
		httpError(w, "Lưu key thất bại: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"path": path})
}

// ========================== Xuất / Nhập ==========================

func (app *App) buildExportPayload() (transferPayload, error) {
	app.configMu.RLock()
	defer app.configMu.RUnlock()

	p := transferPayload{
		Groups:  append([]string{}, app.config.Groups...),
		Proxies: append([]ProxyConfig{}, app.config.Proxies...),
	}
	for _, s := range app.config.Servers {
		ts := transferServer{ServerConfig: s}
		if s.KeyPath != "" {
			key, err := readKeyFile(expandPath(s.KeyPath))
			if err != nil {
				return p, fmt.Errorf("server %s: không đọc được file key %s: %w", s.Label, s.KeyPath, err)
			}
			ts.KeyData = string(key)
			ts.KeyPath = ""
		}
		p.Servers = append(p.Servers, ts)
	}
	return p, nil
}

func serverDupKey(host string, port int, user string) string {
	if port == 0 {
		port = 22
	}
	if user == "" {
		user = "root"
	}
	return strings.ToLower(normalizeHost(host)) + "|" + strconv.Itoa(port) + "|" + user
}

// summarizeImport — Đếm trước khi nhập (caller giữ configMu)
func (app *App) summarizeImportLocked(p transferPayload) transferSummary {
	have := make(map[string]bool)
	for _, s := range app.config.Servers {
		have[serverDupKey(s.Host, s.Port, s.User)] = true
	}
	sum := transferSummary{Servers: len(p.Servers), Groups: len(p.Groups), Proxies: len(p.Proxies)}
	for _, s := range p.Servers {
		k := serverDupKey(s.Host, s.Port, s.User)
		if have[k] {
			sum.Duplicates++
		}
		have[k] = true // trùng ngay trong mã cũng chỉ nhập 1 lần
	}
	return sum
}

// importPayload — Gộp dữ liệu nhập vào dữ liệu hiện có: thêm cụm/proxy/server mới,
// server trùng host + port + user thì bỏ qua (không ghi đè).
func (app *App) importPayload(p transferPayload) (transferSummary, error) {
	app.configMu.Lock()
	sum := app.summarizeImportLocked(p)

	// Proxy: dùng lại proxy giống hệt đã có, còn lại thêm mới với ID mới
	proxyMap := make(map[string]string) // ID trong mã → ID ở máy này
	for _, px := range p.Proxies {
		oldID := px.ID
		if validateProxy(&px) != nil {
			continue
		}
		for _, e := range app.config.Proxies {
			if e.Type == px.Type && strings.EqualFold(e.Host, px.Host) && e.Port == px.Port &&
				e.Username == px.Username && e.Password == px.Password {
				proxyMap[oldID] = e.ID
				break
			}
		}
		if _, ok := proxyMap[oldID]; !ok {
			px.ID = app.nextProxyIDLocked()
			app.config.Proxies = append(app.config.Proxies, px)
			proxyMap[oldID] = px.ID
			sum.ProxiesAdded++
		}
	}

	// Cụm: thêm cụm chưa có (so không phân biệt hoa thường), giữ thứ tự trong mã
	groupName := func(name string) string {
		name = strings.TrimSpace(name)
		if name == "" {
			name = "Default"
		}
		for _, g := range app.config.Groups {
			if strings.EqualFold(g, name) {
				return g
			}
		}
		app.config.Groups = append(app.config.Groups, name)
		sum.GroupsAdded++
		return name
	}
	for _, g := range p.Groups {
		groupName(g)
	}

	have := make(map[string]bool)
	for _, s := range app.config.Servers {
		have[serverDupKey(s.Host, s.Port, s.User)] = true
	}
	var added []ServerConfig
	for _, ts := range p.Servers {
		cfg := ts.ServerConfig
		cfg.Host = normalizeHost(cfg.Host)
		k := serverDupKey(cfg.Host, cfg.Port, cfg.User)
		if cfg.Host == "" || have[k] {
			continue
		}
		have[k] = true
		cfg.ID = app.nextServerIDLocked()
		if cfg.Port == 0 {
			cfg.Port = 22
		}
		if cfg.User == "" {
			cfg.User = "root"
		}
		if cfg.Label == "" {
			cfg.Label = cfg.Host
		}
		cfg.Group = groupName(cfg.Group)
		cfg.ProxyID = proxyMap[cfg.ProxyID] // proxy không có trong mã → kết nối trực tiếp
		if ts.KeyData != "" {
			path, err := app.writeImportedKey(cfg.ID, ts.KeyData)
			if err != nil {
				app.configMu.Unlock()
				return sum, fmt.Errorf("lưu SSH key của %s: %w", cfg.Label, err)
			}
			cfg.KeyPath = path
		}
		app.config.Servers = append(app.config.Servers, cfg)
		added = append(added, cfg)
	}
	sum.ServersAdded = len(added)
	err := app.saveConfigLocked()
	app.configMu.Unlock()
	if err != nil {
		return sum, fmt.Errorf("lưu dữ liệu: %w", err)
	}

	for _, cfg := range added {
		app.startAgent(cfg)
	}
	return sum, nil
}

// ========================== HTTP ==========================

// handleTransferExport — POST /api/transfer/export {password}
func (app *App) handleTransferExport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpError(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	p, err := app.buildExportPayload()
	if err != nil {
		httpError(w, err.Error(), http.StatusBadRequest)
		return
	}
	code, err := encodeTransfer(p, req.Password)
	if err != nil {
		httpError(w, "Xuất dữ liệu thất bại: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{
		"code":     code,
		"servers":  len(p.Servers),
		"groups":   len(p.Groups),
		"proxies":  len(p.Proxies),
		"password": req.Password != "",
	})
}

// handleTransferImport — POST /api/transfer/import {code, password, preview}
// preview=true chỉ giải mã và đếm, không ghi gì.
func (app *App) handleTransferImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code     string `json:"code"`
		Password string `json:"password"`
		Preview  bool   `json:"preview"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, transferMaxSize)).Decode(&req); err != nil {
		httpError(w, "Invalid request body", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")

	p, err := decodeTransfer(req.Code, req.Password)
	switch {
	case errors.Is(err, errNeedPassword):
		json.NewEncoder(w).Encode(transferSummary{NeedsPassword: true})
		return
	case err != nil:
		httpError(w, err.Error(), http.StatusBadRequest)
		return
	}

	if req.Preview {
		app.configMu.RLock()
		sum := app.summarizeImportLocked(p)
		app.configMu.RUnlock()
		json.NewEncoder(w).Encode(sum)
		return
	}
	sum, err := app.importPayload(p)
	if err != nil {
		httpError(w, err.Error(), http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(sum)
}
