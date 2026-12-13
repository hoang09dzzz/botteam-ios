import AuthenticationServices
import CryptoKit
import Security
import UIKit
import WebKit

/// BOT-TEAM for iPhone and iPad: the site in a WKWebView.
///
/// - "BotTeamApp/<version>" is added to the User-Agent, so the site shows its in-app login button and dark theme.
/// - Google does not allow signing in inside a web view. When the site navigates to /app-login, the app makes a
///   one-time secret (verifier) and opens /app-login?c=base64url(sha256(verifier)) in ASWebAuthenticationSession
///   (Safari, with the user's Safari sign-ins). The page ends at botteam://login?code=..., which the session hands
///   back here. The app posts code + verifier to /api/app/redeem inside the web view, which sets the session cookie.
/// - Links to other sites (Zalo, Facebook, phone numbers) open outside, in their own app or Safari.
final class WebViewController: UIViewController, WKNavigationDelegate, WKUIDelegate,
    ASWebAuthenticationPresentationContextProviding {

    static let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0.0"
    static let host = "shop.bot-team.com"
    static let base = "https://" + host
    static let start = URL(string: base + "/#/accs")!
    static let background = UIColor(red: 6 / 255, green: 24 / 255, blue: 38 / 255, alpha: 1)

    private var web: WKWebView!
    private var authSession: ASWebAuthenticationSession?
    private var loginStartedAt = Date.distantPast

    override var preferredStatusBarStyle: UIStatusBarStyle { .lightContent }

    override func loadView() {
        let config = WKWebViewConfiguration()
        config.applicationNameForUserAgent = "Mobile/15E148 BotTeamApp/\(Self.version) (iOS)"
        config.allowsInlineMediaPlayback = true
        config.mediaTypesRequiringUserActionForPlayback = .all
        config.websiteDataStore = .default() // keeps the login cookie between launches
        if #available(iOS 15.4, *) {
            config.preferences.isElementFullscreenEnabled = true // the game screen's full screen button
        }

        let root = UIView()
        root.backgroundColor = Self.background
        web = WKWebView(frame: .zero, configuration: config)
        web.isOpaque = false
        web.backgroundColor = Self.background
        web.scrollView.backgroundColor = Self.background
        web.scrollView.contentInsetAdjustmentBehavior = .never
        web.navigationDelegate = self
        web.uiDelegate = self
        web.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(web)
        // The page leaves room for the home bar itself (env(safe-area-inset-bottom)) but not for the notch.
        NSLayoutConstraint.activate([
            web.topAnchor.constraint(equalTo: root.safeAreaLayoutGuide.topAnchor),
            web.leadingAnchor.constraint(equalTo: root.safeAreaLayoutGuide.leadingAnchor),
            web.trailingAnchor.constraint(equalTo: root.safeAreaLayoutGuide.trailingAnchor),
            web.bottomAnchor.constraint(equalTo: root.bottomAnchor),
        ])
        view = root
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        web.load(URLRequest(url: Self.start))
    }

    // MARK: - Sign in through Safari

    private func startLogin() {
        // One tap can report the navigation twice, and a second session would replace the first.
        guard Date().timeIntervalSince(loginStartedAt) > 3, authSession == nil else { return }
        loginStartedAt = Date()
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { return }
        let verifier = Self.base64url(Data(bytes))
        let challenge = Self.base64url(Data(SHA256.hash(data: Data(verifier.utf8))))
        guard let url = URL(string: Self.base + "/app-login?c=" + challenge) else { return }

        let done: ASWebAuthenticationSession.CompletionHandler = { [weak self] callback, _ in
            DispatchQueue.main.async {
                guard let self = self else { return }
                self.authSession = nil
                // No callback: the user closed the sign-in sheet.
                guard let callback = callback, callback.host == "login",
                      let code = URLComponents(url: callback, resolvingAgainstBaseURL: false)?
                        .queryItems?.first(where: { $0.name == "code" })?.value
                else { return }
                self.redeem(code: code, verifier: verifier)
            }
        }
        let session: ASWebAuthenticationSession
        if #available(iOS 17.4, *) {
            session = ASWebAuthenticationSession(url: url, callback: .customScheme("botteam"), completionHandler: done)
        } else {
            session = ASWebAuthenticationSession(url: url, callbackURLScheme: "botteam", completionHandler: done)
        }
        session.presentationContextProvider = self
        session.prefersEphemeralWebBrowserSession = false // reuse the Safari sign-in if there is one
        authSession = session
        session.start()
    }

    /// Posts the one-time code with this app's verifier from inside the web view, so the session cookie lands here.
    private func redeem(code: String, verifier: String) {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
        guard !code.isEmpty, code.count <= 128, code.unicodeScalars.allSatisfy(allowed.contains) else { return }
        let html = """
        <!doctype html><meta name="viewport" content="width=device-width"><body style="background:#061826">
        <form method="post" action="/api/app/redeem"><input type="hidden" name="code" value="\(code)">\
        <input type="hidden" name="v" value="\(verifier)"></form><script>document.forms[0].submit()</script></body>
        """
        web.loadHTMLString(html, baseURL: URL(string: Self.base + "/"))
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        view.window ?? ASPresentationAnchor()
    }

    private static func base64url(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    // MARK: - Navigation

    private func openOutside(_ url: URL) {
        guard let scheme = url.scheme?.lowercased(), ["http", "https", "mailto", "tel", "sms"].contains(scheme) else { return }
        UIApplication.shared.open(url)
    }

    func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
                 decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
        guard let url = action.request.url else { return decisionHandler(.cancel) }
        let scheme = url.scheme?.lowercased() ?? ""
        guard let frame = action.targetFrame else {
            // target=_blank link: open outside (window.open() goes to createWebViewWith instead)
            openOutside(url)
            return decisionHandler(.cancel)
        }
        if !frame.isMainFrame { return decisionHandler(.allow) } // the Cloudflare check runs in a frame
        if scheme == "about" || scheme == "data" || scheme == "blob" { return decisionHandler(.allow) }
        if (scheme == "https" || scheme == "http"), url.host?.lowercased() == Self.host {
            if url.path == "/app-login" {
                startLogin()
                return decisionHandler(.cancel)
            }
            return decisionHandler(.allow)
        }
        openOutside(url)
        decisionHandler(.cancel)
    }

    func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
                 for action: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
        if let url = action.request.url { openOutside(url) }
        return nil
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        let e = error as NSError
        if e.domain == NSURLErrorDomain && e.code == NSURLErrorCancelled { return }
        if e.domain == "WebKitErrorDomain" && e.code == 102 { return } // stopped by decidePolicyFor
        showOffline()
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        webView.load(URLRequest(url: Self.start))
    }

    private func showOffline() {
        let html = """
        <!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <body style="margin:0;display:grid;place-items:center;min-height:100vh;background:#061826;color:#EAF6FF;\
        font:17px/1.5 -apple-system,system-ui,sans-serif;text-align:center"><div style="padding:24px">
        <p style="font-size:20px;font-weight:700;margin:0 0 6px">Không kết nối được máy chủ</p>
        <p style="color:#7F9DB6;margin:0 0 20px">Kiểm tra mạng rồi bấm Thử lại. Acc treo vẫn chạy bình thường.</p>
        <a href="\(Self.start.absoluteString)" style="display:inline-block;padding:12px 26px;border-radius:10px;\
        background:#38A8DD;color:#fff;text-decoration:none;font-weight:700">Thử lại</a></div></body>
        """
        web.loadHTMLString(html, baseURL: nil)
    }

    // MARK: - alert(), confirm(), prompt() from the page (a web view shows nothing without these)

    private func present(_ alert: UIAlertController, otherwise fallback: () -> Void) {
        guard presentedViewController == nil, view.window != nil else { return fallback() }
        present(alert, animated: true)
    }

    func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
        let a = UIAlertController(title: nil, message: message, preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler() })
        present(a, otherwise: completionHandler)
    }

    func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
        let a = UIAlertController(title: nil, message: message, preferredStyle: .alert)
        a.addAction(UIAlertAction(title: "Huỷ", style: .cancel) { _ in completionHandler(false) })
        a.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler(true) })
        present(a) { completionHandler(false) }
    }

    func webView(_ webView: WKWebView, runJavaScriptTextInputPanelWithPrompt prompt: String, defaultText: String?,
                 initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (String?) -> Void) {
        let a = UIAlertController(title: nil, message: prompt, preferredStyle: .alert)
        a.addTextField { $0.text = defaultText }
        a.addAction(UIAlertAction(title: "Huỷ", style: .cancel) { _ in completionHandler(nil) })
        a.addAction(UIAlertAction(title: "OK", style: .default) { [weak a] _ in completionHandler(a?.textFields?.first?.text) })
        present(a) { completionHandler(nil) }
    }
}
