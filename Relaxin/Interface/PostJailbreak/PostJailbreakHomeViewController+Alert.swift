//
//  PostJailbreakHomeViewController+Alert.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

extension PostJailbreakHomeViewController {
    struct Alert {
        enum Kind {
            case notice
            case userspaceRebootRequired
            case relaxinUpdateRequiresReboot
        }

        let title: String
        let message: String
        var kind = Kind.notice

        static func userspaceRebootRequired(
            in resourceBundle: Bundle
        ) -> Alert {
            Alert(
                title: String(
                    localized: "Userspace Reboot Required",
                    bundle: resourceBundle
                ),
                message: String(
                    localized: "A userspace reboot is necessary to apply the changes. Do you want to do it now?",
                    bundle: resourceBundle
                ),
                kind: .userspaceRebootRequired
            )
        }

        static func relaxinUpdateRequiresReboot(
            in resourceBundle: Bundle
        ) -> Alert {
            Alert(
                title: String(
                    localized: "Relaxin Update",
                    bundle: resourceBundle
                ),
                message: String(
                    localized: "You need to restart the device to finish the Relaxin version update.",
                    bundle: resourceBundle
                ),
                kind: .relaxinUpdateRequiresReboot
            )
        }
    }
}
