//
//  AutorunConfiguration.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

enum AutorunAction: String {
    case jailbreak = "1"
    case removeBeforeJailbreak = "2"

    static var requested: Self? {
        ProcessInfo.processInfo.environment["RELAXIN_AUTORUN_JAILBREAK"]
            .flatMap(Self.init(rawValue:))
    }
}

struct AutorunConfiguration {
    static let defaults = Self(
        countdownSeconds: 30,
        password: nil
    )
    private static let validCountdownSeconds = 1 ..< Int.max / 2

    let countdownSeconds: Int
    let password: String?

    private init(
        countdownSeconds: Int,
        password: String?
    ) {
        self.countdownSeconds = countdownSeconds
        self.password = password
    }

    init(jsonData: Data) throws {
        let file = try JSONDecoder().decode(File.self, from: jsonData)
        guard Self.validCountdownSeconds.contains(file.countdownSeconds),
              !file.password.isEmpty,
              file.password.utf8.count <= 1024,
              file.password.unicodeScalars.allSatisfy({
                  !CharacterSet.controlCharacters.contains($0)
              })
        else {
            throw DecodingError.dataCorrupted(
                .init(codingPath: [], debugDescription: "Invalid autorun configuration")
            )
        }
        self.init(
            countdownSeconds: file.countdownSeconds,
            password: file.password
        )
    }

    static func legacy(countdownContents: String?) -> Self {
        let seconds = countdownContents
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .flatMap(Int.init)
        return Self(
            countdownSeconds: seconds.flatMap {
                validCountdownSeconds.contains($0) ? $0 : nil
            } ?? defaults.countdownSeconds,
            password: nil
        )
    }

    private struct File: Decodable {
        let countdownSeconds: Int
        let password: String
    }
}
