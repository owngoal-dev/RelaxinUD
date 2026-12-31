//
//  HomeViewController+MenuAction.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

enum ToggleOption: CaseIterable, Hashable {
    case tweakInjection
    case appJIT
    case idownload

    func title(in resourceBundle: Bundle) -> String {
        switch self {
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
    }

    func menuTitle(isEnabled: Bool, resourceBundle: Bundle) -> String {
        let state = isEnabled
            ? String(localized: "ON", bundle: resourceBundle)
            : String(localized: "OFF", bundle: resourceBundle)
        return "\(title(in: resourceBundle)): \(state)"
    }

    private var valueKeyPath: WritableKeyPath<JailbreakConfiguration, Bool> {
        switch self {
        case .tweakInjection:
            \JailbreakConfiguration.tweakInjectionEnabled
        case .appJIT:
            \JailbreakConfiguration.appJITEnabled
        case .idownload:
            \JailbreakConfiguration.idownloadEnabled
        }
    }

    func isEnabled(in configuration: JailbreakConfiguration) -> Bool {
        configuration[keyPath: valueKeyPath]
    }

    func toggle(in configuration: inout JailbreakConfiguration) {
        configuration[keyPath: valueKeyPath].toggle()
    }
}

extension HomeViewController {
    enum ConfirmationAction: Hashable {
        case removeJailbreak
        case resetRelaxin

        var menuAction: MenuAction {
            switch self {
            case .removeJailbreak:
                .removeJailbreak
            case .resetRelaxin:
                .resetRelaxin
            }
        }
    }

    enum MenuAction: Hashable {
        case jailbreak
        case advancedOptions
        case maintenance
        case credits
        case openOwnGoalStudioPicks
        case showSoftwareLicense
        case joinDiscord
        case toggleOption(ToggleOption)
        case jetsamMultiplier
        case setJetsamMultiplier(JailbreakConfiguration.JetsamMultiplier)
        case resetRelaxin
        case exportKernelcache
        case exportLogs
        case removeJailbreak
        case confirm(ConfirmationAction)
        case back
    }
}
