//
//  RelaxinApp.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Combine
import Foundation
import SwiftUI

private let networkAccessProbeURL = URL(
    string: "https://captive.apple.com/hotspot-detect.html"
)!

struct RelaxinApp: App {
    @UIApplicationDelegateAdaptor(RelaxinAppDelegate.self) private var appDelegate
    private let runtime: RelaxinRuntime

    init() {
        let runtime = RelaxinRuntime.native
        self.runtime = runtime
        AppLog.bootstrap(dataDirectory: runtime.dataDirectory)
        AppLog.connectEngineLogging()
        AppLog.connectPostJailbreakLogging()
        AppLog.removeStaleExportArchives(in: runtime.temporaryDirectory)
        AppLog.info(
            Self.self,
            "app init version=\(AppInfo.version(in: runtime.resourceBundle)) "
                + "build=\(AppInfo.build(in: runtime.resourceBundle)) arch=\(AppInfo.arch)"
        )
        AppLog.info(Self.self, "target \(JailbreakTarget.current.logDescription)")
        TerminalCharacterBackgroundImage.prepare()
        requestNetworkAccess()
    }

    var body: some Scene {
        WindowGroup(id: "main") {
            RootView(runtime: runtime)
        }
        .commandsReplaced {
            CommandGroup(replacing: .newItem) {}
        }
    }

    private func requestNetworkAccess() {
        Task.detached {
            try? await Task.sleep(for: .seconds(1))
            _ = try? await URLSession.shared.data(from: networkAccessProbeURL)
        }
    }
}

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

@MainActor
private final class RelaxinAppDelegate: NSObject, UIApplicationDelegate {
    func application(
        _: UIApplication,
        configurationForConnecting session: UISceneSession,
        options _: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let configuration = session.configuration
        configuration.delegateClass = RelaxinSceneDelegate.self
        return configuration
    }
}

@MainActor
private final class RelaxinSceneDelegate: NSObject, UIWindowSceneDelegate {
    func scene(
        _: UIScene,
        willConnectTo _: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        if let item = connectionOptions.shortcutItem {
            HomeScreenShortcut.shared.handle(item)
        }
    }

    func windowScene(
        _: UIWindowScene,
        performActionFor shortcutItem: UIApplicationShortcutItem,
        completionHandler: @escaping (Bool) -> Void
    ) {
        completionHandler(HomeScreenShortcut.shared.handle(shortcutItem))
    }
}
