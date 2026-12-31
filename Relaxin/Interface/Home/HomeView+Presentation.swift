//
//  HomeView+Presentation.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

extension HomeView {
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
