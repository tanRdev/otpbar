import AppKit
import Foundation
import WebKit

// No OTPBar credentials, network, files, or application data are used.
final class Probe: NSObject, NSApplicationDelegate, WKNavigationDelegate {
    private var tray: NSStatusItem?
    private var window: NSWindow?
    private var webview: WKWebView?

    func applicationDidFinishLaunching(_ notification: Notification) {
        print("AppKit launched")
        fflush(stdout)
        tray = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        tray?.button?.title = "QA"
        print("Native menu bar initialized")
        fflush(stdout)
        let frame = NSRect(x: 0, y: 0, width: 320, height: 420)
        window = NSWindow(contentRect: frame, styleMask: [.borderless],
                          backing: .buffered, defer: false)
        window?.isOpaque = false
        window?.backgroundColor = .clear
        webview = WKWebView(frame: frame, configuration: WKWebViewConfiguration())
        webview?.navigationDelegate = self
        window?.contentView = webview
        print("WKWebView initialized")
        fflush(stdout)
        webview?.loadHTMLString("<!doctype html><title>native-fixture-ready</title><p>QA</p>", baseURL: nil)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        webView.evaluateJavaScript("document.title") { value, error in
            guard error == nil, value as? String == "native-fixture-ready" else {
                fputs("Local WebKit JavaScript fixture did not finish\n", stderr)
                exit(1)
            }
            print("Local WebKit rendered and executed JavaScript")
            fflush(stdout)
            exit(0)
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let probe = Probe()
app.delegate = probe
app.run()
