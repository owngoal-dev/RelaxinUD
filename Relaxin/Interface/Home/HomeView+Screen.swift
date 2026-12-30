//
//  HomeView+Screen.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import CoreGraphics
import Foundation

extension HomeView {
    enum Screen: Equatable {
        case home
        case advancedOptions
        case maintenance
        case credits
        case jetsamMultiplier
        case confirmation(ConfirmationAction)
        case engine

        enum TerminalSurface {
            case home
            case command(String)
            case credits
            case engine
        }

        var showsMenu: Bool {
            self != .engine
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
            case .engine:
                .engine
            case .credits:
                .credits
            case .advancedOptions:
                .command("relaxin/advanced-options")
            case .maintenance:
                .command("relaxin/maintenance")
            case .confirmation:
                .command("relaxin/confirm")
            case .jetsamMultiplier:
                .command("relaxin/advanced-options/jetsam-multiplier")
            }
        }

        var backDestination: Screen? {
            switch self {
            case .advancedOptions, .maintenance, .credits:
                .home
            case .jetsamMultiplier:
                .advancedOptions
            case let .confirmation(action):
                switch action {
                case .removeJailbreak:
                    .maintenance
                case .resetRelaxin:
                    .maintenance
                }
            case .home, .engine:
                nil
            }
        }

        func preferredMenuAction(
            configuration: JailbreakConfiguration
        ) -> MenuAction? {
            guard case .jetsamMultiplier = self else { return nil }
            return .setJetsamMultiplier(configuration.jetsamMultiplier)
        }

        func menuEntries(
            configuration: JailbreakConfiguration,
            canExportKernelcache: Bool,
            resourceBundle: Bundle
        ) -> [(action: MenuAction, title: String)] {
            switch self {
            case .home:
                return [
                    (
                        .jailbreak,
                        String(localized: "Jailbreak", bundle: resourceBundle)
                    ),
                    (
                        .advancedOptions,
                        String(localized: "Advanced Options", bundle: resourceBundle)
                    ),
                    (
                        .maintenance,
                        String(localized: "Maintenance Tools", bundle: resourceBundle)
                    ),
                    (.credits, String(localized: "Credits", bundle: resourceBundle)),
                ]
            case .advancedOptions:
                return [
                    (
                        .toggleOption(.tweakInjection),
                        optionTitle(
                            for: .tweakInjection,
                            configuration: configuration,
                            resourceBundle: resourceBundle
                        )
                    ),
                    (
                        .toggleOption(.appJIT),
                        optionTitle(
                            for: .appJIT,
                            configuration: configuration,
                            resourceBundle: resourceBundle
                        )
                    ),
                    (
                        .toggleOption(.idownload),
                        optionTitle(
                            for: .idownload,
                            configuration: configuration,
                            resourceBundle: resourceBundle
                        )
                    ),
                    (
                        .jetsamMultiplier,
                        "\(String(localized: "Jetsam Multiplier", bundle: resourceBundle)): \(configuration.jetsamMultiplier.title(in: resourceBundle))"
                    ),
                    (.back, String(localized: "Back", bundle: resourceBundle)),
                ]
            case .maintenance:
                var entries: [(MenuAction, String)] = [
                    (.exportLogs, String(localized: "Export Logs", bundle: resourceBundle)),
                ]
                if canExportKernelcache {
                    entries.append(
                        (
                            .exportKernelcache,
                            String(localized: "Export Kernelcache", bundle: resourceBundle)
                        )
                    )
                }
                entries.append(contentsOf: [
                    (
                        .confirm(.resetRelaxin),
                        String(localized: "Reset Relaxin", bundle: resourceBundle)
                    ),
                    (
                        .confirm(.removeJailbreak),
                        String(localized: "Remove Jailbreak", bundle: resourceBundle)
                    ),
                    (.back, String(localized: "Back", bundle: resourceBundle)),
                ])
                return entries
            case .credits:
                return [
                    (
                        .showSoftwareLicense,
                        String(localized: "Software License", bundle: resourceBundle)
                    ),
                    (
                        .openOwnGoalStudioPicks,
                        String(localized: "OwnGoal Studio's Best", bundle: resourceBundle)
                    ),
                    (
                        .joinDiscord,
                        String(localized: "Join Discord", bundle: resourceBundle)
                    ),
                    (.back, String(localized: "Back", bundle: resourceBundle)),
                ]
            case .jetsamMultiplier:
                return JailbreakConfiguration.JetsamMultiplier.allCases.map {
                    (.setJetsamMultiplier($0), $0.title(in: resourceBundle))
                } + [(.back, String(localized: "Back", bundle: resourceBundle))]
            case let .confirmation(action):
                let title = switch action {
                case .resetRelaxin:
                    String(localized: "Reset Relaxin", bundle: resourceBundle)
                case .removeJailbreak:
                    String(localized: "Remove Jailbreak", bundle: resourceBundle)
                }
                return [
                    (
                        action.menuAction,
                        "\(String(localized: "Execute", bundle: resourceBundle)): \(title)"
                    ),
                    (.back, String(localized: "Back", bundle: resourceBundle)),
                ]
            case .engine:
                return []
            }
        }

        private func optionTitle(
            for option: ToggleOption,
            configuration: JailbreakConfiguration,
            resourceBundle: Bundle
        ) -> String {
            let state = option.isEnabled(in: configuration)
                ? String(localized: "ON", bundle: resourceBundle)
                : String(localized: "OFF", bundle: resourceBundle)
            return "\(option.title(in: resourceBundle)): \(state)"
        }
    }
}
