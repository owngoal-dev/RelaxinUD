//
//  EngineSession+Types.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

extension EngineSession {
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
