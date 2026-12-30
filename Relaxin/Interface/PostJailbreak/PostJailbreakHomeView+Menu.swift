//
//  PostJailbreakHomeView+Menu.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import CoreGraphics
import Foundation

extension PostJailbreakHomeView {
    enum Screen: Equatable {
        case home
        case advancedOptions
        case resetAndRemoval
        case reinstallPackageManagers
        case credits
        case confirmation(ConfirmationAction)

        enum TerminalSurface {
            case home
            case command(String)
            case credits
        }

        var terminalHeight: CGFloat {
            self == .credits
                ? HomeContentLayout.creditsTerminalHeight
                : HomeContentLayout.terminalHeight
        }

        var terminalSurface: TerminalSurface {
            switch self {
            case .home:
                .home
            case .advancedOptions:
                .command("relaxin/advanced-options")
            case .resetAndRemoval:
                .command("relaxin/advanced-options/reset-and-remove")
            case .reinstallPackageManagers:
                .command("relaxin/advanced-options/reset-and-remove/reinstall-package-managers")
            case .credits:
                .credits
            case .confirmation:
                .command("relaxin/confirm")
            }
        }

        var backDestination: Screen? {
            switch self {
            case .advancedOptions, .credits:
                .home
            case .resetAndRemoval:
                .advancedOptions
            case .reinstallPackageManagers:
                .resetAndRemoval
            case let .confirmation(action):
                switch action {
                case .restartSpringBoard, .restartUserspace:
                    .home
                case .reinstallIrisin:
                    .reinstallPackageManagers
                case .removeJailbreak:
                    .resetAndRemoval
                }
            case .home:
                nil
            }
        }

        func menuEntries(
            runtimeOptions: PostJailbreakSession.RuntimeOptions,
            resourceBundle: Bundle
        ) -> [(action: MenuAction, title: String)] {
            switch self {
            case .home:
                [
                    (
                        .confirm(.restartSpringBoard),
                        String(
                            localized: "Restart SpringBoard",
                            bundle: resourceBundle
                        )
                    ),
                    (
                        .confirm(.restartUserspace),
                        String(
                            localized: "Restart Userspace",
                            bundle: resourceBundle
                        )
                    ),
                    (
                        .advancedOptions,
                        String(localized: "Advanced Options", bundle: resourceBundle)
                    ),
                    (.credits, String(localized: "Credits", bundle: resourceBundle)),
                ]
            case .advancedOptions:
                [
                    (
                        .toggleOption(.tweakInjection),
                        ToggleOption.tweakInjection.title(
                            in: runtimeOptions,
                            resourceBundle: resourceBundle
                        )
                    ),
                    (
                        .toggleOption(.appJIT),
                        ToggleOption.appJIT.title(
                            in: runtimeOptions,
                            resourceBundle: resourceBundle
                        )
                    ),
                    (
                        .toggleOption(.idownload),
                        ToggleOption.idownload.title(
                            in: runtimeOptions,
                            resourceBundle: resourceBundle
                        )
                    ),
                    (
                        .resetAndRemoval,
                        String(localized: "Reset & Remove", bundle: resourceBundle)
                    ),
                    (.back, String(localized: "Back", bundle: resourceBundle)),
                ]
            case .resetAndRemoval:
                [
                    (
                        .refreshJailbreakApps,
                        String(
                            localized: "Refresh Jailbreak Apps",
                            bundle: resourceBundle
                        )
                    ),
                    (
                        .resetMobilePassword,
                        String(
                            localized: "Reset Mobile Password",
                            bundle: resourceBundle
                        )
                    ),
                    (
                        .reinstallPackageManagers,
                        String(localized: "Package Managers", bundle: resourceBundle)
                    ),
                    (
                        .confirm(.removeJailbreak),
                        String(localized: "Remove Jailbreak", bundle: resourceBundle)
                    ),
                    (.back, String(localized: "Back", bundle: resourceBundle)),
                ]
            case .reinstallPackageManagers:
                [
                    (
                        .confirm(.reinstallIrisin),
                        String(localized: "Reinstall Irisin", bundle: resourceBundle)
                    ),
                    (.back, String(localized: "Back", bundle: resourceBundle)),
                ]
            case .credits:
                [
                    (
                        .showSoftwareLicense,
                        String(
                            localized: "Software License",
                            bundle: resourceBundle
                        )
                    ),
                    (
                        .openOwnGoalStudioPicks,
                        String(
                            localized: "OwnGoal Studio's Best",
                            bundle: resourceBundle
                        )
                    ),
                    (
                        .joinDiscord,
                        String(localized: "Join Discord", bundle: resourceBundle)
                    ),
                    (.back, String(localized: "Back", bundle: resourceBundle)),
                ]
            case let .confirmation(action):
                [
                    (
                        action.menuAction,
                        "\(String(localized: "Execute", bundle: resourceBundle)): \(action.title(in: resourceBundle))"
                    ),
                    (.back, String(localized: "Back", bundle: resourceBundle)),
                ]
            }
        }
    }

    enum ToggleOption: CaseIterable, Hashable {
        case tweakInjection
        case appJIT
        case idownload

        func isEnabled(
            in runtimeOptions: PostJailbreakSession.RuntimeOptions
        ) -> Bool {
            switch self {
            case .tweakInjection:
                runtimeOptions.tweakInjectionEnabled
            case .appJIT:
                runtimeOptions.appJITEnabled
            case .idownload:
                runtimeOptions.iDownloadEnabled
            }
        }

        func title(
            in runtimeOptions: PostJailbreakSession.RuntimeOptions,
            resourceBundle: Bundle
        ) -> String {
            let name = switch self {
            case .tweakInjection:
                String(localized: "Tweak Injection", bundle: resourceBundle)
            case .appJIT:
                String(localized: "Allow JIT in Apps", bundle: resourceBundle)
            case .idownload:
                String(
                    localized: "iDownload (Developer Shell)",
                    bundle: resourceBundle
                )
            }
            let state = isEnabled(in: runtimeOptions)
                ? String(localized: "ON", bundle: resourceBundle)
                : String(localized: "OFF", bundle: resourceBundle)
            return "\(name): \(state)"
        }
    }

    enum ConfirmationAction: Hashable {
        case restartSpringBoard
        case restartUserspace
        case reinstallIrisin
        case removeJailbreak

        func title(in resourceBundle: Bundle) -> String {
            switch self {
            case .restartSpringBoard:
                String(localized: "Restart SpringBoard", bundle: resourceBundle)
            case .restartUserspace:
                String(localized: "Restart Userspace", bundle: resourceBundle)
            case .reinstallIrisin:
                String(localized: "Reinstall Irisin", bundle: resourceBundle)
            case .removeJailbreak:
                String(localized: "Remove Jailbreak", bundle: resourceBundle)
            }
        }

        var menuAction: MenuAction {
            switch self {
            case .restartSpringBoard:
                .restartSpringBoard
            case .restartUserspace:
                .restartUserspace
            case .reinstallIrisin:
                .reinstallIrisin
            case .removeJailbreak:
                .removeJailbreak
            }
        }
    }

    enum MenuAction: Hashable {
        case advancedOptions
        case resetAndRemoval
        case reinstallPackageManagers
        case credits
        case openOwnGoalStudioPicks
        case showSoftwareLicense
        case joinDiscord
        case toggleOption(ToggleOption)
        case restartSpringBoard
        case restartUserspace
        case refreshJailbreakApps
        case resetMobilePassword
        case reinstallIrisin
        case removeJailbreak
        case confirm(ConfirmationAction)
        case back
    }
}
