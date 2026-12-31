//
//  RelaxinTerminalContent.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

@MainActor
enum RelaxinTerminalContent {
    static func home(
        isJailbroken: Bool,
        resourceBundle: Bundle
    ) -> NSAttributedString {
        let instructions = String(
            localized: "Press volume buttons to select; hold to confirm...",
            bundle: resourceBundle
        )
        return TerminalStyle.joined(
            baseLines(isJailbroken: isJailbroken, resourceBundle: resourceBundle)
                + [
                    TerminalStyle.plain(""),
                    TerminalStyle.dim(instructions),
                ]
        )
    }

    static func running(
        output: [TerminalOutputLine],
        resourceBundle: Bundle
    ) -> NSAttributedString {
        TerminalStyle.joined(
            baseLines(isJailbroken: false, resourceBundle: resourceBundle)
                + commandLines(prompt: "❯", command: "relaxin do", output: output)
        )
    }

    static func command(
        command: String,
        output: [TerminalOutputLine],
        isJailbroken: Bool,
        resourceBundle: Bundle
    ) -> NSAttributedString {
        TerminalStyle.joined(
            baseLines(isJailbroken: isJailbroken, resourceBundle: resourceBundle)
                + commandLines(prompt: ">", command: command, output: output)
        )
    }
}
