// SSH Monitor cho iOS: lõi Go (cùng code với bản Windows) chạy server tại 127.0.0.1,
// app chỉ là một WKWebView toàn màn hình mở giao diện đó — giống cửa sổ WebView2 bên Windows.

import Security
import UIKit
import WebKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        window = UIWindow(frame: UIScreen.main.bounds)
        window?.rootViewController = WebViewController()
        window?.makeKeyAndVisible()
        return true
    }
}

// Màu nền giống --bg-body của giao diện (#020817)
private let appBackground = UIColor(red: 0x02 / 255, green: 0x08 / 255, blue: 0x17 / 255, alpha: 1)

// Cầu nối cho trang: mở link ngoài bằng Safari, lưu file (.sshm) qua bảng chia sẻ của iOS
private let bridgeScript = """
window.sshmPlatform = 'ios';
document.documentElement.classList.add('platform-ios');
window.openExternal = u => window.webkit.messageHandlers.sshm.postMessage({ type: 'open', url: String(u) });
window.saveFile = (name, text) => window.webkit.messageHandlers.sshm.postMessage({ type: 'save', name: String(name), text: String(text) });
"""

final class WebViewController: UIViewController, WKNavigationDelegate, WKScriptMessageHandler {
    private var webView: WKWebView!
    private var appURL: URL?

    override var preferredStatusBarStyle: UIStatusBarStyle { .lightContent }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = appBackground

        let config = WKWebViewConfiguration()
        config.userContentController.add(self, name: "sshm")
        config.userContentController.addUserScript(
            WKUserScript(source: bridgeScript, injectionTime: .atDocumentStart, forMainFrameOnly: true))

        webView = WKWebView(frame: .zero, configuration: config)
        webView.isOpaque = false
        webView.backgroundColor = appBackground
        webView.scrollView.backgroundColor = appBackground
        webView.navigationDelegate = self
        webView.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(webView)
        let safe = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            webView.topAnchor.constraint(equalTo: safe.topAnchor),
            webView.bottomAnchor.constraint(equalTo: safe.bottomAnchor),
            webView.leadingAnchor.constraint(equalTo: safe.leadingAnchor),
            webView.trailingAnchor.constraint(equalTo: safe.trailingAnchor),
        ])

        startCore()
    }

    // Khởi động lõi Go với thư mục dữ liệu + khóa mã hóa, rồi mở trang
    private func startCore() {
        do {
            let dir = try FileManager.default
                .url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
                .appendingPathComponent("SSH Monitor", isDirectory: true)
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let key = try DataKey.load(fallbackDir: dir)

            let cDir = strdup(dir.path), cKey = strdup(key)
            defer { free(cDir); free(cKey) }
            guard let cResult = SSHMStart(cDir, cKey) else { throw AppError("Lõi Go không trả kết quả") }
            let result = String(cString: cResult)
            free(cResult)

            if result.hasPrefix("error:") { throw AppError(String(result.dropFirst(6))) }
            guard let url = URL(string: result) else { throw AppError("URL không hợp lệ: \(result)") }
            appURL = url
            webView.load(URLRequest(url: url))
        } catch {
            showError("\(error)")
        }
    }

    private func showError(_ message: String) {
        let text = message
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
        webView.loadHTMLString("""
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <body style="background:#020817;color:#e2e8f0;font:16px -apple-system;padding:24px">
        <h3 style="color:#f87171">Không khởi động được SSH Monitor</h3><p>\(text)</p></body>
        """, baseURL: nil)
    }

    // ---------- Tin nhắn từ trang ----------

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any], let type = body["type"] as? String else { return }
        switch type {
        case "open":
            if let s = body["url"] as? String, let url = URL(string: s), ["http", "https"].contains(url.scheme) {
                UIApplication.shared.open(url)
            }
        case "save":
            guard let name = body["name"] as? String, let text = body["text"] as? String else { return }
            shareFile(name: (name as NSString).lastPathComponent, text: text)
        default:
            break
        }
    }

    // Ghi ra file tạm rồi mở bảng chia sẻ (Lưu vào Tệp, AirDrop, Zalo...)
    private func shareFile(name: String, text: String) {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(name)
        do {
            try text.write(to: url, atomically: true, encoding: .utf8)
        } catch {
            return
        }
        let sheet = UIActivityViewController(activityItems: [url], applicationActivities: nil)
        sheet.popoverPresentationController?.sourceView = view // iPad
        sheet.popoverPresentationController?.sourceRect = CGRect(x: view.bounds.midX, y: view.bounds.midY, width: 0, height: 0)
        present(sheet, animated: true)
    }

    // ---------- Điều hướng ----------

    // Link ra ngoài (GitHub, Telegram...) mở bằng Safari, không mở trong app
    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        if let url = action.request.url, let scheme = url.scheme, ["http", "https"].contains(scheme),
           url.host != appURL?.host {
            UIApplication.shared.open(url)
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    // Server chưa sẵn sàng (vd. vừa mở lại sau khi iOS thu hồi socket lúc app nằm nền) → thử lại
    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        guard let url = appURL, (error as NSError).code != NSURLErrorCancelled else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { webView.load(URLRequest(url: url)) }
    }

    // iOS giết tiến trình web khi thiếu bộ nhớ → tải lại trang
    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        webView.reload()
    }
}

struct AppError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

// Khóa mã hóa data.bin: 32 byte ngẫu nhiên, tạo một lần, cất trong Keychain (chỉ máy này).
// Một số công cụ ký lại IPA làm hỏng quyền Keychain → khi đó cất trong file ở thư mục dữ liệu của app.
enum DataKey {
    private static let service = "SSHMonitor.DataKey"
    private static let account = "data"

    static func load(fallbackDir: URL) throws -> String {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data, data.count == 32 {
            return hex(data)
        }

        let fallback = fallbackDir.appendingPathComponent("datakey")
        if let data = try? Data(contentsOf: fallback), data.count == 32 {
            return hex(data)
        }

        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            throw AppError("Không tạo được khóa mã hóa")
        }
        let data = Data(bytes)
        if status == errSecItemNotFound {
            let add: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: account,
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ]
            if SecItemAdd(add as CFDictionary, nil) == errSecSuccess {
                return hex(data)
            }
        }
        try data.write(to: fallback, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        return hex(data)
    }

    private static func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
}
