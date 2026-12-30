//
//  HomeView+Credits.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

enum RelaxinCredits {
    static let discordURL = URL(string: "https://discord.gg/vqhDEep2mN")!

    private struct Entry {
        let name: String
        let destination: URL?
        let role: String
        let style: (String) -> String

        private func roleText(startingAt column: Int) -> String {
            guard !role.isEmpty else { return "" }
            if role.hasPrefix("\r\n") {
                return role
            }
            let spacing = max(0, column - name.count)
            return String(repeating: " ", count: spacing) + "(\(role))"
        }

        func characterCount(roleColumn: Int) -> Int {
            name.count + roleText(startingAt: roleColumn).count
        }

        init(
            _ name: String,
            destination: URL? = nil,
            secondary: String = "",
            style: @escaping (String) -> String = TerminalStyle.accent
        ) {
            self.name = name
            self.destination = destination
            role = secondary
            self.style = style
        }

        /// Applies terminal styling after truncation so SwiftTerm always receives complete ANSI sequences.
        func terminalLine(
            visibleCharacterCount: Int,
            roleColumn: Int
        ) -> String {
            let roleText = roleText(startingAt: roleColumn)
            let visibleName = String(name.prefix(visibleCharacterCount))
            let visibleRoleCount = max(0, visibleCharacterCount - name.count)
            let visibleRole = String(roleText.prefix(visibleRoleCount))
            var line = style(visibleName)
            if let destination {
                line = TerminalStyle.hyperlink(
                    line,
                    destination: destination
                )
            }
            guard !visibleRole.isEmpty else { return line }
            return line + TerminalStyle.dim(visibleRole)
        }
    }

    private static let title = "An OwnGoal Studio Project"
    private static let minimumRoleSpacing = 2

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

    private static let roleColumn =
        (entries.filter { !$0.role.isEmpty }.map(\.name.count).max() ?? 0) + minimumRoleSpacing

    static let characterCount = title.count + entries.reduce(0) { count, entry in
        count + entry.characterCount(roleColumn: roleColumn)
    }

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
            let characterCount = entry.characterCount(roleColumn: roleColumn)
            if characterCount == 0 {
                guard remainingCharacterCount > 0 else { break }
                lines.append("")
                continue
            }

            guard remainingCharacterCount > 0 else { break }
            let entryCharacterCount = min(
                remainingCharacterCount,
                characterCount
            )
            lines.append(
                entry.terminalLine(
                    visibleCharacterCount: entryCharacterCount,
                    roleColumn: roleColumn
                )
            )
            remainingCharacterCount -= entryCharacterCount
        }

        return lines
    }
}
