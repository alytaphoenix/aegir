// AegirBar — menu bar extra (NSStatusItem) for the aegir pf jail.
// activationPolicy .accessory: menu bar only, no Dock icon.

import AppKit
#if canImport(AegirCore)
import AegirCore
#endif

// MARK: - App delegate

final class AppDelegate: NSObject, NSApplicationDelegate {
    private let poller = StatsPoller()
    private let control = ControlClient()
    private let menuBuilder = MenuBuilder()

    private var statusItem: NSStatusItem!
    private var state = BarState()
    private var refreshTimer: Timer?
    private var statsWindow: StatsWindowController?

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)

        // Poller callbacks arrive on a background queue; UI work goes to main.
        poller.onUpdate = { [weak self] result in
            DispatchQueue.main.async { self?.applyPollResult(result) }
        }

        updateStatusItem()
        rebuildMenu()

        refreshTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) {
            [weak self] _ in self?.poller.pollOnce()
        }
        poller.pollOnce()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    // MARK: State -> UI (main thread)

    private func applyPollResult(_ result: Result<AegirStats, Error>) {
        switch result {
        case .success(let stats):
            state = BarState(stats: stats, unreachable: false)
        case .failure:
            // Don't spam errors: just reflect the unreachable state.
            state.unreachable = true
        }
        updateStatusItem()
        rebuildMenu()
        statsWindow?.update(with: state.stats)
    }

    private func updateStatusItem() {
        if let image = NSImage(systemSymbolName: state.iconSymbolName,
                               accessibilityDescription: "Aegir jail status") {
            image.isTemplate = true
            statusItem.button?.image = image
        }
        statusItem.button?.toolTip = state.tooltip
    }

    private func rebuildMenu() {
        statusItem.menu = menuBuilder.build(state: state, actions: MenuActions(
            toggleJail: { [weak self] in self?.toggleJail() },
            runJailTest: { [weak self] in self?.runJailTest() },
            checkForUpdates: { [weak self] in self?.checkForUpdates() },
            showStatsWindow: { [weak self] in self?.showStatsWindow() },
            openLogs: { Self.openLogs() },
            quit: { NSApp.terminate(nil) }
        ))
    }

    // MARK: Actions (socket work on background queues, UI on main)

    private func toggleJail() {
        guard let stats = state.stats else { return }
        let turnOn = !stats.jail.on
        control.send(AegirRequest(cmd: .jailSet, on: turnOn)) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                switch result {
                case .success(let response):
                    if response.ok {
                        self.poller.pollOnce() // immediate stats refresh
                    } else {
                        self.showAlert(title: "Jail Change Failed",
                                       message: response.error ?? "The daemon rejected the request.")
                    }
                case .failure(let error):
                    self.showAlert(title: "Jail Change Failed",
                                   message: String(describing: error))
                }
            }
        }
    }

    private func runJailTest() {
        control.send(AegirRequest(cmd: .jailTest)) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                switch result {
                case .success(let response):
                    if response.ok {
                        self.showAlert(title: "Jail Test",
                                       message: PayloadParsing.jailTestSummary(response.data))
                        self.poller.pollOnce() // refresh counters after the test
                    } else {
                        self.showAlert(title: "Jail Test Failed",
                                       message: response.error ?? "The daemon rejected the request.")
                    }
                case .failure(let error):
                    self.showAlert(title: "Jail Test Failed",
                                   message: String(describing: error))
                }
            }
        }
    }

    private func checkForUpdates() {
        control.send(AegirRequest(cmd: .updateCheck)) { [weak self] result in
            DispatchQueue.main.async {
                guard let self else { return }
                switch result {
                case .success(let response):
                    if response.ok {
                        self.showAlert(title: "Engine Update Check",
                                       message: PayloadParsing.updateCheckSummary(response.data))
                    } else {
                        self.showAlert(title: "Update Check Failed",
                                       message: response.error ?? "The daemon rejected the request.")
                    }
                case .failure(let error):
                    self.showAlert(title: "Update Check Failed",
                                   message: String(describing: error))
                }
            }
        }
    }

    private func showStatsWindow() {
        if statsWindow == nil {
            statsWindow = StatsWindowController(statsProvider: { [weak self] in
                self?.state.stats
            })
        }
        statsWindow?.show()
    }

    private static func openLogs() {
        // Reveals /var/log/aegir in Finder; file contents still need sudo
        // while the jail is on (directory is 0700 root:wheel).
        NSWorkspace.shared.open(URL(fileURLWithPath: AegirPaths.logDir))
    }

    private func showAlert(title: String, message: String) {
        let alert = NSAlert()
        alert.alertStyle = .informational
        alert.messageText = title
        alert.informativeText = message
        alert.runModal()
    }
}

// MARK: - Entry point

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
