package main

// Phần xuất ra C cho app Swift (build bằng -buildmode=c-archive → libsshcore.a + libsshcore.h)

/*
#include <stdlib.h>
*/
import "C"

// SSHMStart — trả về URL trang ("http://127.0.0.1:8888") hoặc "error:<lý do>".
// Chuỗi trả về do bên Swift giải phóng bằng free().
//
//export SSHMStart
func SSHMStart(dataDir, keyHex *C.char) *C.char {
	url, err := startMobile(C.GoString(dataDir), C.GoString(keyHex))
	if err != nil {
		return C.CString("error:" + err.Error())
	}
	return C.CString(url)
}

// c-archive vẫn cần hàm main của package main (không được gọi)
func main() {}
