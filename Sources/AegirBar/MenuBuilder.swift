// MenuBuilder — builds the status item menu from a BarState snapshot.

import AppKit
#if canImport(AegirCore)
import AegirCore
#endif

struct MenuActions {
    var toggleJail: () -> Void
    var runJailTest: () -> Void
    var checkForUpdates: () -> Void
    var showStatsWindow: () -> Void
    var openLogs: () -> Void
    var quit: () -> Void
}

/// NSMenuItem actions are selector-based; this box lets us use closures.
/// Instances are retained by MenuBuilder for the lifetime of each menu.
private final class ActionTarget: NSObject {
    let handler: () -> Void

    init(_ handler: @escaping () -> Void) {
        self.handler = handler
    }

    @objc func invoke() {
        handler()
    }
}

final class MenuBuilder {
    private var targets: [ActionTarget] = []

    func build(state: BarState, actions: MenuActions) -> NSMenu {
        targets.removeAll()
        let menu = NSMenu(title: "Aegir")

        // Disabled status lines at the top.
        for line in state.statusLines {
            let item = menu.addItem(withTitle: line, action: nil, keyEquivalent: "")
            item.isEnabled = false
        }

        menu.addItem(.separator())

        let toggleTitle = state.jailOn ? "Turn Jail Off" : "Turn Jail On"
        let toggle = addItem(to: menu, title: toggleTitle, handler: actions.toggleJail)
        // Without a known jail state we can't pick a safe direction.
        toggle.isEnabled = !state.unreachable && state.stats != nil

        addItem(to: menu, title: "Run Jail Test", handler: actions.runJailTest)
        addItem(to: menu, title: "Check for Updates", handler: actions.checkForUpdates)
        addItem(to: menu, title: "Show Stats Window…", handler: actions.showStatsWindow)
        addItem(to: menu, title: "Open Logs", handler: actions.openLogs)

        menu.addItem(.separator())
        addItem(to: menu, title: "Quit", handler: actions.quit)

        return menu
    }

    @discardableResult
    private func addItem(to menu: NSMenu, title: String,
                         handler: @escaping () -> Void) -> NSMenuItem {
        let target = ActionTarget(handler)
        targets.append(target)
        let item = NSMenuItem(title: title,
                              action: #selector(ActionTarget.invoke),
                              keyEquivalent: "")
        item.target = target
        menu.addItem(item)
        return item
    }
}
