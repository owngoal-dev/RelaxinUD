//
//  SceneDelegate.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

@MainActor
final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    /// Prevents resizable iPad windows from clipping the terminal column.
    private static let minimumPadWindowSize = CGSize(width: 560, height: 760)

    var window: UIWindow?

    func scene(
        _ scene: UIScene,
        willConnectTo _: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        if let item = connectionOptions.shortcutItem {
            HomeScreenShortcut.shared.handle(item)
        }

        guard let windowScene = scene as? UIWindowScene else { return }
        if UIDevice.current.userInterfaceIdiom == .pad {
            windowScene.sizeRestrictions?.minimumSize = Self.minimumPadWindowSize
        }

        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = HomeViewController(runtime: .native)
        window.makeKeyAndVisible()
        self.window = window
    }

    func windowScene(
        _: UIWindowScene,
        performActionFor shortcutItem: UIApplicationShortcutItem,
        completionHandler: @escaping (Bool) -> Void
    ) {
        completionHandler(HomeScreenShortcut.shared.handle(shortcutItem))
    }
}
