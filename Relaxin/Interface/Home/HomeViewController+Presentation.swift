//
//  HomeViewController+Presentation.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

extension HomeViewController {
    enum Presentation {
        struct Alert {
            enum Kind {
                case notice
                case suspendsApplication
                case jailbreakRemovalComplete
            }

            let title: String
            let message: String
            var kind = Kind.notice

            static func jailbreakRemovalComplete(in resourceBundle: Bundle) -> Alert {
                Alert(
                    title: String(
                        localized: "Jailbreak Removal Complete",
                        bundle: resourceBundle
                    ),
                    message: String(
                        localized: "Jailbreak removal is complete. Restarting the device is recommended before continuing.",
                        bundle: resourceBundle
                    ),
                    kind: .jailbreakRemovalComplete
                )
            }
        }
    }
}

extension HomeViewController {
    func present(_ alert: Presentation.Alert) {
        modalPresenter.presentAlert(
            title: alert.title,
            message: alert.message,
            actions: actions(for: alert.kind)
        )
    }

    private func actions(for kind: Presentation.Alert.Kind) -> [AlertAction] {
        let resourceBundle = runtime.resourceBundle
        return switch kind {
        case .notice:
            [AlertAction(title: String(localized: "OK", bundle: resourceBundle))]
        case .suspendsApplication:
            [
                AlertAction(title: String(localized: "OK", bundle: resourceBundle)) { [weak self] in
                    self?.suspendApplication()
                },
            ]
        case .jailbreakRemovalComplete:
            [
                AlertAction(
                    title: String(localized: "Exit", bundle: resourceBundle),
                    style: .cancel
                ) { [weak self] in
                    self?.suspendApplication()
                },
                AlertAction(
                    title: String(localized: "Reboot", bundle: resourceBundle),
                    isPreferred: true
                ) { [weak self] in
                    self?.restartDeviceAfterRemoval()
                },
            ]
        }
    }
}
