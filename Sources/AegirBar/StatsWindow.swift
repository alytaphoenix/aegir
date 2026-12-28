// StatsWindow — "Aegir Stats" window: read-only monospaced pretty-printed
// JSON of the full AegirStats, auto-refreshing every 5s while visible.

import AppKit
#if canImport(AegirCore)
import AegirCore
#endif

final class StatsWindowController: NSObject, NSWindowDelegate {
    private var window: NSWindow?
    private var textView: NSTextView?
    private var refreshTimer: Timer?

    /// Provides the latest stats snapshot. Called on the main thread.
    private let statsProvider: () -> AegirStats?

    init(statsProvider: @escaping () -> AegirStats?) {
        self.statsProvider = statsProvider
        super.init()
    }

    func show() {
        if window == nil { buildWindow() }
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate()
        startTimer()
        render()
    }

    /// Called on the main thread whenever a poll completes.
    func update(with stats: AegirStats?) {
        guard window?.isVisible == true else { return }
        render()
    }

    func windowWillClose(_ notification: Notification) {
        refreshTimer?.invalidate()
        refreshTimer = nil
    }

    // MARK: Private

    private func buildWindow() {
        let textView = NSTextView(frame: NSRect(x: 0, y: 0, width: 480, height: 360))
        textView.font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
        textView.isEditable = false
        textView.isSelectable = true
        textView.isRichText = false
        textView.isAutomaticQuoteSubstitutionEnabled = false
        textView.backgroundColor = .textBackgroundColor

        let scroll = NSScrollView(frame: textView.frame)
        scroll.documentView = textView
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true

        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 420),
                              styleMask: [.titled, .closable, .resizable],
                              backing: .buffered, defer: false)
        window.title = "Aegir Stats"
        window.contentView = scroll
        window.delegate = self
        window.center()
        window.isReleasedWhenClosed = false

        self.window = window
        self.textView = textView
    }

    private func startTimer() {
        refreshTimer?.invalidate()
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) {
            [weak self] _ in self?.render()
        }
    }

    private func render() {
        guard let textView else { return }
        let text: String
        if let stats = statsProvider() {
            text = Self.prettyJSON(stats) ?? "Unable to encode stats."
        } else {
            text = "Aegir daemon unreachable — no stats available."
        }
        let attributes: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedSystemFont(ofSize: 12, weight: .regular),
            .foregroundColor: NSColor.labelColor,
        ]
        textView.textStorage?.setAttributedString(
            NSAttributedString(string: text, attributes: attributes))
    }

    static func prettyJSON(_ stats: AegirStats) -> String? {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(stats) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }
}
