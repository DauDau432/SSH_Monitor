#!/bin/bash
# Build lõi Go (cùng code với bản Windows) thành thư viện tĩnh cho app iOS.
# Chạy trên macOS có Xcode. Kết quả: ios/build/go/{iphoneos,iphonesimulator}/libsshcore.a + libsshcore.h
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=ios/build/go

build() { # $1 = SDK, $2 = cờ phiên bản iOS tối thiểu
	local sdk=$1 minver=$2
	local flags="-isysroot $(xcrun --sdk "$sdk" --show-sdk-path) $minver -arch arm64"
	mkdir -p "$OUT/$sdk"
	CGO_ENABLED=1 GOOS=ios GOARCH=arm64 CC="$(xcrun --sdk "$sdk" -f clang)" \
		CGO_CFLAGS="$flags" CGO_LDFLAGS="$flags" \
		go build -buildmode=c-archive -trimpath -o "$OUT/$sdk/libsshcore.a" .
}

build iphoneos -mios-version-min=15.0
build iphonesimulator -mios-simulator-version-min=15.0
cp "$OUT/iphoneos/libsshcore.h" "$OUT/libsshcore.h"
