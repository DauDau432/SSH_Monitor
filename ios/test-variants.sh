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

# Entitlements gắn vào chữ ký tạm (như IPA thường) — công cụ ký trên iPhone thay team của chứng chỉ vào
TEAM=93N58FY332
entitlements() { # $1 Bundle ID
	cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>application-identifier</key><string>$TEAM.$1</string>
	<key>com.apple.developer.team-identifier</key><string>$TEAM</string>
	<key>get-task-allow</key><false/>
	<key>keychain-access-groups</key><array><string>$TEAM.$1</string></array>
</dict>
</plist>
EOF
}

# $1 tên file IPA, $2 Bundle ID, $3 tên hiện trên màn hình chính, $4 go|nogo, $5 full|min (Info.plist),
# $6 ent|noent (entitlements), $7 số phiên bản (app = giữ như app)
variant() {
	local name=$1 bundle=$2 display=$3 core=$4 plist=$5 ent=$6 ver=$7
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
	if [ "$ver" = app ]; then xcodegen generate; else APP_VERSION=$ver xcodegen generate; fi
	xcodebuild -project SSHMonitor.xcodeproj -target SSHMonitor -configuration Release \
		-sdk iphoneos SYMROOT="$W/sym" \
		CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" build -quiet
	mkdir -p Payload
	cp -R sym/Release-iphoneos/SSHMonitor.app Payload/
	if [ "$ent" = ent ]; then
		entitlements "$bundle" > ent.plist
		codesign --force --sign - --timestamp=none --entitlements ent.plist Payload/SSHMonitor.app
		codesign -d --entitlements - Payload/SSHMonitor.app
	else
		codesign --force --sign - --timestamp=none Payload/SSHMonitor.app
	fi
	zip -qry "$OUT/$name.ipa" Payload
	cd "$IOS"
	echo "::endgroup::"
}

# Lượt 1 (bản 1–4: đổi Bundle ID, Info.plist tối giản, bỏ lõi Go, app trống) đều không cài được
variant SSHMonitor-5-app-trong-entitlements      com.sshm.test5 SSHM5 nogo min  ent   app
variant SSHMonitor-6-app-trong-phien-ban-1.0     com.sshm.test6 SSHM6 nogo min  noent 1.0
variant SSHMonitor-7-app-that-entitlements       com.sshm.test7 SSHM7 go   full ent   app
variant SSHMonitor-8-app-that-entitlements-1.0   com.sshm.test8 SSHM8 go   full ent   1.0
ls -l "$OUT"
