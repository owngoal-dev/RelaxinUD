//
//  JailbreakTarget.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

/// Immutable device identity.
struct JailbreakTarget {
    enum ConfirmationError: Error {
        case missingDeviceIdentifier
        case missingBuild
        case missingCPUFamily

        func localizedDescription(in resourceBundle: Bundle) -> String {
            switch self {
            case .missingDeviceIdentifier:
                String(
                    localized: "The exact device identifier could not be read.",
                    bundle: resourceBundle
                )
            case .missingBuild:
                String(
                    localized: "The exact iOS build number could not be read.",
                    bundle: resourceBundle
                )
            case .missingCPUFamily:
                String(
                    localized: "The device CPU family could not be read.",
                    bundle: resourceBundle
                )
            }
        }
    }

    static let current = JailbreakTarget(
        deviceIdentifier: DeviceInfo.modelIdentifier,
        cpuFamily: DeviceInfo.cpuFamily,
        osVersion: DeviceInfo.osVersion,
        osBuild: DeviceInfo.osBuild
    )

    let deviceIdentifier: String
    let cpuFamily: UInt32?
    let osVersion: String
    let osBuild: String?

    var cpuFamilyDescription: String {
        cpuFamily.map { String(format: "0x%08X", $0) } ?? "unavailable"
    }

    var buildDescription: String {
        osBuild ?? "unavailable"
    }

    var logDescription: String {
        "device=\(deviceIdentifier) cpu_family=\(cpuFamilyDescription) ios=\(osVersion) build=\(buildDescription)"
    }
}
