#!/bin/bash
# Build nhiều bản IPA thử để tìm vì sao iPhone không cài được SSH Monitor.
# Mỗi bản khác bản gốc ở một chỗ và có Bundle ID riêng. Kết quả: ipa-test/*.ipa
# Cần chạy ios/build-go.sh trước (bản có lõi Go dùng ios/build/go).
set -euo pipefail
cd "$(dirname "$0")"
IOS="$PWD"
OUT="$IOS/../ipa-test"
WORK="$IOS/../work"
rm -rf "$OUT" "$WORK"
mkdir -p "$OUT" "$WORK"
export APP_VERSION=$(sed -n 's/^const AppVersion = "\(.*\)"/\1/p' ../version.go)

# App trống: chỉ một dòng chữ, không có lõi Go
MINIMAL_SWIFT='import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        let vc = UIViewController()
        vc.view.backgroundColor = .black
        let label = UILabel(frame: vc.view.bounds)
        label.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        label.text = "Ban thu: cai duoc!"
        label.textColor = .white
        label.textAlignment = .center
        vc.view.addSubview(label)
        window = UIWindow(frame: UIScreen.main.bounds)
        window?.rootViewController = vc
        window?.makeKeyAndVisible()
        return true
    }
}'

# Info.plist tối giản: tiếng Anh, không có mô tả quyền, không màu màn hình chờ
MINIMAL_PLIST='<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key><string>en</string>
	<key>CFBundleDisplayName</key><string>X</string>
	<key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
	<key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
	<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
	<key>CFBundleName</key><string>$(PRODUCT_NAME)</string>
	<key>CFBundlePackageType</key><string>APPL</string>
	<key>CFBundleShortVersionString</key><string>$(MARKETING_VERSION)</string>
	<key>CFBundleVersion</key><string>$(CURRENT_PROJECT_VERSION)</string>
	<key>LSRequiresIPhoneOS</key><true/>
	<key>NSAppTransportSecurity</key><dict><key>NSAllowsLocalNetworking</key><true/></dict>
	<key>UILaunchScreen</key><dict/>
	<key>UISupportedInterfaceOrientations</key><array><string>UIInterfaceOrientationPortrait</string></array>
</dict>
</plist>'

# $1 tên file IPA, $2 Bundle ID, $3 tên hiện trên màn hình chính, $4 go|nogo, $5 full|min (Info.plist)
variant() {
	local name=$1 bundle=$2 display=$3 core=$4 plist=$5
	local W="$WORK/$name"
	echo "::group::$name"
	mkdir -p "$W"
	cp -R "$IOS/project.yml" "$IOS/SSHMonitor" "$IOS/build" "$W/"
	cd "$W"
	sed -i '' "s/com.daudau432.sshmonitor/$bundle/" project.yml
	if [ "$core" = nogo ]; then
		sed -i '' -e '/OTHER_LDFLAGS/d' -e '/SWIFT_OBJC_BRIDGING_HEADER/d' project.yml
		rm SSHMonitor/Bridging-Header.h
		printf '%s\n' "$MINIMAL_SWIFT" > SSHMonitor/App.swift
	fi
	if [ "$plist" = min ]; then
		printf '%s\n' "$MINIMAL_PLIST" > SSHMonitor/Info.plist
	fi
	/usr/libexec/PlistBuddy -c "Set :CFBundleDisplayName $display" SSHMonitor/Info.plist
	xcodegen generate
	xcodebuild -project SSHMonitor.xcodeproj -target SSHMonitor -configuration Release \
		-sdk iphoneos SYMROOT="$W/sym" \
		CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" build -quiet
	mkdir -p Payload
	cp -R sym/Release-iphoneos/SSHMonitor.app Payload/
	codesign --force --sign - --timestamp=none Payload/SSHMonitor.app
	zip -qry "$OUT/$name.ipa" Payload
	cd "$IOS"
	echo "::endgroup::"
}

variant SSHMonitor-1-doi-bundle-id      com.sshm.test1 SSHM1 go   full
variant SSHMonitor-2-plist-toi-gian     com.sshm.test2 SSHM2 go   min
variant SSHMonitor-3-khong-co-loi-go    com.sshm.test3 SSHM3 nogo full
variant SSHMonitor-4-app-trong          com.sshm.test4 SSHM4 nogo min
ls -l "$OUT"
