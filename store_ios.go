package main

import (
	"crypto/rand"
	"fmt"
)

// iOS không có DPAPI → mã hóa AES-256-GCM bằng khóa ngẫu nhiên 32 byte do app Swift
// tạo một lần và cất trong Keychain của máy, truyền vào lúc khởi động (SSHMStart).
var dataKey []byte

func protectData(plain []byte) ([]byte, error) {
	gcm, err := newGCM(dataKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func unprotectData(sealed []byte) ([]byte, error) {
	gcm, err := newGCM(dataKey)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, fmt.Errorf("dữ liệu quá ngắn")
	}
	n := gcm.NonceSize()
	return gcm.Open(nil, sealed[:n], sealed[n:], nil)
}
