package main

import (
	"bytes"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ========================== Windows DPAPI ==========================

// protectData — mã hóa gắn với tài khoản Windows đang dùng
func protectData(plain []byte) ([]byte, error) {
	return dpapiCall(plain, true)
}

func unprotectData(sealed []byte) ([]byte, error) {
	return dpapiCall(sealed, false)
}

func dpapiCall(in []byte, protect bool) ([]byte, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("dữ liệu rỗng")
	}
	inBlob := windows.DataBlob{Size: uint32(len(in)), Data: &in[0]}
	var out windows.DataBlob
	var err error
	if protect {
		name, _ := windows.UTF16PtrFromString("SSH Monitor")
		err = windows.CryptProtectData(&inBlob, name, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&inBlob, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return bytes.Clone(unsafe.Slice(out.Data, out.Size)), nil
}
