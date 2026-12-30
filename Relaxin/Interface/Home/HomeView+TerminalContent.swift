//
//  HomeView+TerminalContent.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

enum RelaxinTerminalContent {
    static func home(
        isJailbroken: Bool,
        autorunSecondsRemaining: Int? = nil,
        resourceBundle: Bundle
    ) -> String {
        var lines = baseLines(
            isJailbroken: isJailbroken,
            resourceBundle: resourceBundle
        )
        lines.append("")
        let instructions = if let seconds = autorunSecondsRemaining {
            String(
                localized: "Jailbreak starts in \(seconds) s. Touch the screen or press a volume button to cancel...",
                bundle: resourceBundle
            )
        } else {
            String(
                localized: "Press volume buttons to select; hold to confirm...",
                bundle: resourceBundle
            )
        }
        lines.append(
            TerminalStyle.dim(instructions) + " "
        )
        lines.append("")
        return TerminalStyle.clearAndHome + TerminalStyle.hideCursor + lines.joined(separator: "\r\n")
    }

    static func running(
        output: [TerminalOutputLine],
        isJailbroken: Bool,
        terminalWidth: Int,
        resourceBundle: Bundle
    ) -> String {
        var lines = baseLines(
            isJailbroken: isJailbroken,
            resourceBundle: resourceBundle
        )
        lines.append("")
        lines.append(TerminalStyle.accent("❯") + " relaxin do")
        lines.append("")
        lines.append(contentsOf: output.flatMap {
            render($0, width: terminalWidth)
        })
        lines.append("")
        return TerminalStyle.clearAndHome + TerminalStyle.hideCursor + lines.joined(separator: "\r\n")
    }

    static func command(
        command: String,
        output: [TerminalOutputLine],
        isJailbroken: Bool,
        terminalWidth: Int,
        resourceBundle: Bundle
    ) -> String {
        var lines = baseLines(
            isJailbroken: isJailbroken,
            resourceBundle: resourceBundle
        )
        lines.append("")
        lines.append(TerminalStyle.accent(">") + " \(command)")
        if !output.isEmpty {
            lines.append("")
            lines.append(contentsOf: output.flatMap {
                render($0, width: terminalWidth)
            })
        }
        return TerminalStyle.clearAndHome
            + TerminalStyle.hideCursor
            + lines.joined(separator: "\r\n")
    }

    /// Credits omits the Relaxin banner and command header.
    static func credits(
        visibleCharacterCount: Int
    ) -> String {
        let cursorVisibility = visibleCharacterCount < RelaxinCredits.characterCount
            ? TerminalStyle.showCursor
            : TerminalStyle.hideCursor
        return TerminalStyle.clearAndHome
            + cursorVisibility
            + RelaxinCredits.terminalLines(
                visibleCharacterCount: visibleCharacterCount
            ).joined(separator: "\r\n")
    }
}
