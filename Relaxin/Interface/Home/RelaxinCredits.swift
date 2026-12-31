//
//  RelaxinCredits.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

enum RelaxinCredits {
    static let discordURL = URL(string: "https://discord.gg/vqhDEep2mN")!
    static let ownGoalStudioPicksURL = URL(string: "https://owngoal.dev")!

    static func softwareLicenseURL(in resourceBundle: Bundle) -> URL? {
        resourceBundle.url(forResource: "Licenses", withExtension: "txt")
    }

    /// What to say when there is no license file to share.
    static func softwareLicenseUnavailable(
        in resourceBundle: Bundle
    ) -> (title: String, message: String) {
        (
            String(
                localized: "Software License Unavailable",
                bundle: resourceBundle
            ),
            String(
                localized: "The software license file is missing.",
                bundle: resourceBundle
            )
        )
    }

    private struct Entry: Sendable {
        let name: String
        let destination: URL?
        let style: @Sendable (String) -> String

        init(
            _ name: String,
            destination: URL? = nil,
            style: @escaping @Sendable (String) -> String = TerminalStyle.accent
        ) {
            self.name = name
            self.destination = destination
            self.style = style
        }

        /// Applies terminal styling after truncation so SwiftTerm always receives complete ANSI sequences.
        func terminalLine(visibleCharacterCount: Int) -> String {
            let line = style(String(name.prefix(visibleCharacterCount)))
            guard let destination else { return line }
            return TerminalStyle.hyperlink(line, destination: destination)
        }
    }

    private static let title = "An OwnGoal Studio Project"

    private static let entries = [
        Entry(""),
        Entry("Special Thanks", style: TerminalStyle.dim),
        Entry(
            "Dopamine",
            destination: URL(string: "https://github.com/opa334/Dopamine")!
        ),
        Entry(""),
        Entry(
            "and assistance from AI",
            style: TerminalStyle.danger
        ),
    ]

    static let characterCount = title.count + entries.reduce(0) { $0 + $1.name.count }

    static var accessibleLinks: [TerminalPresenter.AccessibleLink] {
        entries.compactMap { entry in
            entry.destination.map {
                TerminalPresenter.AccessibleLink(
                    label: entry.name,
                    destination: $0
                )
            }
        }
    }

    static func terminalLines(
        visibleCharacterCount: Int
    ) -> [String] {
        var remainingCharacterCount = min(
            max(0, visibleCharacterCount),
            characterCount
        )
        guard remainingCharacterCount > 0 else { return [] }

        let visibleTitleCharacterCount = min(
            remainingCharacterCount,
            title.count
        )
        let visibleTitle = String(title.prefix(visibleTitleCharacterCount))
        var lines = [TerminalStyle.bold(visibleTitle)]
        remainingCharacterCount -= visibleTitleCharacterCount

        for entry in entries {
            guard remainingCharacterCount > 0 else { break }
            if entry.name.isEmpty {
                lines.append("")
                continue
            }

            let entryCharacterCount = min(
                remainingCharacterCount,
                entry.name.count
            )
            lines.append(entry.terminalLine(visibleCharacterCount: entryCharacterCount))
            remainingCharacterCount -= entryCharacterCount
        }

        return lines
    }

    /// Reports a growing visible character count until the credits are complete or the task is cancelled.
    @MainActor static func reveal(_ show: (Int) -> Void) async {
        var visibleCharacterCount = 0
        while visibleCharacterCount < characterCount {
            do {
                try await Task.sleep(
                    for: .milliseconds(.random(in: 15 ... 35))
                )
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
            visibleCharacterCount = min(
                visibleCharacterCount + .random(in: 1 ... 4),
                characterCount
            )
            show(visibleCharacterCount)
        }
    }
}
