//
//  JailbreakConfiguration.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation
import RelaxinEngine

/// App-owned jailbreak options passed into `RLXEngine` as a manifest snapshot.
struct JailbreakConfiguration {
    private enum StorageKey {
        static let tweakInjectionEnabled = "tweakInjectionEnabled"
        static let appJITEnabled = "appJITEnabled"
        static let jetsamMultiplier = "jetsamMultiplier"
    }

    private let defaults: UserDefaults

    var tweakInjectionEnabled: Bool {
        didSet {
            defaults.set(
                tweakInjectionEnabled,
                forKey: StorageKey.tweakInjectionEnabled
            )
        }
    }

    var appJITEnabled: Bool {
        didSet {
            defaults.set(
                appJITEnabled,
                forKey: StorageKey.appJITEnabled
            )
        }
    }

    var idownloadEnabled: Bool {
        didSet {
            IDownloadPreference.setEnabled(idownloadEnabled, in: defaults)
        }
    }

    var jetsamMultiplier: JetsamMultiplier {
        didSet {
            defaults.set(
                jetsamMultiplier.rawValue,
                forKey: StorageKey.jetsamMultiplier
            )
        }
    }

    init(defaults: UserDefaults) {
        self.defaults = defaults
        defaults.register(defaults: [
            StorageKey.tweakInjectionEnabled: true,
            StorageKey.appJITEnabled: false,
            StorageKey.jetsamMultiplier: JetsamMultiplier.three.rawValue,
        ])
        tweakInjectionEnabled = defaults.bool(
            forKey: StorageKey.tweakInjectionEnabled
        )
        appJITEnabled = defaults.bool(forKey: StorageKey.appJITEnabled)
        idownloadEnabled = IDownloadPreference.isEnabled(in: defaults)
        jetsamMultiplier = defaults
            .string(forKey: StorageKey.jetsamMultiplier)
            .flatMap(JetsamMultiplier.init(rawValue:))
            ?? .three
    }

    func manifest(
        for target: JailbreakTarget,
        removesJailbreak: Bool,
        bootLogoUsesDarkAppearance: Bool,
        autorunConfiguration: AutorunConfiguration?
    ) throws -> EngineSession.Manifest {
        var manifest = try target.confirmedManifest()
        manifest[.tweakInjectionEnabledKey] = tweakInjectionEnabled ? "true" : "false"
        manifest[.appJITEnabledKey] = appJITEnabled ? "true" : "false"
        manifest[.iDownloadEnabledKey] = idownloadEnabled ? "true" : "false"
        manifest[.jetsamMultiplierKey] = jetsamMultiplier.rawValue
        manifest[.removeJailbreakEnabledKey] = removesJailbreak ? "true" : "false"
        manifest[.bootLogoDarkAppearanceKey] = bootLogoUsesDarkAppearance ? "true" : "false"
        if let autorunConfiguration, !removesJailbreak {
            manifest[.skipInitialPromptsKey] = "true"
            if let password = autorunConfiguration.password {
                manifest[.defaultPasswordKey] = password
            }
        }
        return manifest
    }
}

private extension JailbreakTarget {
    func confirmedManifest() throws -> EngineSession.Manifest {
        guard !deviceIdentifier.isEmpty else {
            throw ConfirmationError.missingDeviceIdentifier
        }
        guard let cpuFamily else {
            throw ConfirmationError.missingCPUFamily
        }
        guard let osBuild, !osBuild.isEmpty else {
            throw ConfirmationError.missingBuild
        }

        return [
            .targetDeviceIdentifierKey: deviceIdentifier,
            .targetCPUFamilyKey: String(format: "0x%08X", cpuFamily),
            .targetOSVersionKey: osVersion,
            .targetOSBuildKey: osBuild,
        ]
    }
}
