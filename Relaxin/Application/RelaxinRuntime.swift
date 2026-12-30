//
//  RelaxinRuntime.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation
import RelaxinEngine

struct RelaxinRuntime {
    let environment: RLXRuntimeEnvironment

    static let native = RelaxinRuntime(environment: .default)

    var resourceBundle: Bundle {
        environment.resourceBundle
    }

    var dataDirectory: URL {
        environment.dataDirectoryURL
    }

    var cacheDirectory: URL {
        environment.cacheDirectoryURL
    }

    var temporaryDirectory: URL {
        environment.temporaryDirectoryURL
    }

    var defaults: UserDefaults {
        .standard
    }

    var persistentDomainIdentifier: String? {
        resourceBundle.bundleIdentifier
    }

    var postJailbreakEnvironment: PostJailbreakEnvironment {
        PostJailbreakEnvironment(
            resourceBundle: resourceBundle,
            jailbreakConfigurationDefaults: defaults
        )
    }
}
