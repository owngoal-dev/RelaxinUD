//
//  EngineSession+Types.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import RelaxinEngine

extension EngineSession {
    typealias Manifest = [RLXEngineManifestKey: String]

    struct Failure {
        let report: String
    }

    enum Phase {
        case idle
        case running
        case finished
        case failed(Failure)
    }
}
