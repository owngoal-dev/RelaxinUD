//
//  HomeView+Presentation.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

extension HomeView {
    enum Presentation {
        struct Alert: Identifiable {
            enum Kind {
                case notice
                case suspendsApplication
            }

            let title: String
            let message: String
            var kind = Kind.notice

            var id: String {
                "\(kind)\0\(title)\0\(message)"
            }

            static func jailbreakRemovalComplete(in resourceBundle: Bundle) -> Alert {
                Alert(
                    title: String(
                        localized: "Jailbreak Removal Complete",
                        bundle: resourceBundle
                    ),
                    message: String(
                        localized: "Jailbreak removal is complete. Tap OK to close Relaxin.",
                        bundle: resourceBundle
                    ),
                    kind: .suspendsApplication
                )
            }

            static func trollStoreInstallationRequired(in resourceBundle: Bundle) -> Alert {
                Alert(
                    title: String(
                        localized: "TrollStore Installation Required",
                        bundle: resourceBundle
                    ),
                    message: String(
                        localized: "This device is running a factory-installed version of iOS 17.0. Its kernelcache is only available on the device, and a re-signed IPA cannot read it. Remove this copy, then use TrollStore to install the TIPA version of Relaxin.",
                        bundle: resourceBundle
                    ),
                    kind: .suspendsApplication
                )
            }
        }
    }
}
