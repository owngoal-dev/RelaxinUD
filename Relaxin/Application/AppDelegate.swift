//
//  AppDelegate.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

private let networkAccessProbeURL = URL(
    string: "https://captive.apple.com/hotspot-detect.html"
)!

@MainActor
final class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(
        _: UIApplication,
        willFinishLaunchingWithOptions _: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        let runtime = RelaxinRuntime.native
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
        return true
    }

    func application(
        _: UIApplication,
        configurationForConnecting session: UISceneSession,
        options _: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let configuration = session.configuration
        configuration.delegateClass = SceneDelegate.self
        return configuration
    }

    private func requestNetworkAccess() {
        Task.detached {
            try? await Task.sleep(for: .seconds(1))
            _ = try? await URLSession.shared.data(from: networkAccessProbeURL)
        }
    }
}
