//
//  HomeScreenShortcut.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Combine
import UIKit

@MainActor
final class HomeScreenShortcut {
    static let shared = HomeScreenShortcut()
    @Published private(set) var jailbreakRequested = false

    private init() {}

    @discardableResult
    func handle(_ item: UIApplicationShortcutItem) -> Bool {
        guard item.type == "com.aapl.relaxin.jailbreak" else { return false }
        AppLog.info(Self.self, "received jailbreak shortcut appState=\(UIApplication.shared.applicationState.rawValue)")
        jailbreakRequested = true
        return true
    }

    func consumeJailbreakRequest() -> Bool {
        guard jailbreakRequested else { return false }
        jailbreakRequested = false
        return true
    }
}
