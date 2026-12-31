//
//  HomeViewController+Menu.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

extension HomeViewController {
    var menuItems: [OptionListItem<MenuAction>] {
        screen.menuEntries(
            configuration: configuration,
            canExportKernelcache: kernelcacheExportURL != nil,
            resourceBundle: runtime.resourceBundle
        ).map { entry in
            OptionListItem(id: entry.action, title: entry.title)
        }
    }

    var preferredMenuAction: MenuAction? {
        guard screen == .jetsamMultiplier else { return nil }
        return .setJetsamMultiplier(configuration.jetsamMultiplier)
    }

    var menuShareItems: [MenuAction: URL] {
        switch screen {
        case .maintenance:
            var items: [MenuAction: URL] = logExportState.archiveURL.map {
                [.exportLogs: $0]
            } ?? [:]
            if let kernelcacheExportURL {
                items[.exportKernelcache] = kernelcacheExportURL
            }
            return items
        case .credits:
            return RelaxinCredits.softwareLicenseURL(in: runtime.resourceBundle).map { [.showSoftwareLicense: $0] } ?? [:]
        case .home, .advancedOptions, .jetsamMultiplier, .confirmation, .engine:
            return [:]
        }
    }

    var loadingMenuActions: Set<MenuAction> {
        screen == .maintenance && logExportState.isPreparing
            ? [.exportLogs]
            : []
    }

    func performMenuAction(_ action: MenuAction) {
        switch action {
        case .jailbreak:
            startEngine(removesJailbreak: false)
        case .advancedOptions:
            screen = .advancedOptions
        case .maintenance:
            prepareLogExport()
            screen = .maintenance
        case .credits:
            screen = .credits
        case .openOwnGoalStudioPicks:
            UIApplication.shared.open(RelaxinCredits.ownGoalStudioPicksURL)
        case .showSoftwareLicense:
            showSoftwareLicenseUnavailable()
        case .joinDiscord:
            UIApplication.shared.open(RelaxinCredits.discordURL)
        case let .toggleOption(option):
            option.toggle(in: &configuration)
        case .jetsamMultiplier:
            screen = .jetsamMultiplier
        case let .setJetsamMultiplier(multiplier):
            configuration.jetsamMultiplier = multiplier
            screen = .advancedOptions
        case .resetRelaxin:
            resetRelaxin()
        case .exportLogs:
            prepareLogExport()
        case .exportKernelcache:
            showKernelcacheUnavailable()
        case let .confirm(action):
            screen = .confirmation(action)
        case .removeJailbreak:
            startEngine(removesJailbreak: true)
        case .back:
            if let destination = screen.backDestination {
                screen = destination
            }
        }
    }
}
