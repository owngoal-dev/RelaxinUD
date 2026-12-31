//
//  RelaxinCredits.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

@MainActor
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

    private static let text = TerminalStyle.joined([
        TerminalStyle.bold("An OwnGoal Studio Project"),
        TerminalStyle.plain(""),
        TerminalStyle.dim("Special Thanks"),
        TerminalStyle.link(
            "Dopamine",
            destination: URL(string: "https://github.com/opa334/Dopamine")!
        ),
        TerminalStyle.plain(""),
        TerminalStyle.danger("and assistance from AI"),
    ])

    /// The credits up to a character, with a caret until they are complete.
    static func terminalText(visibleCharacterCount: Int) -> NSAttributedString {
        guard visibleCharacterCount < text.length else { return text }
        let visibleText = NSMutableAttributedString(
            attributedString: text.attributedSubstring(
                from: NSRange(location: 0, length: visibleCharacterCount)
            )
        )
        visibleText.append(TerminalStyle.caret)
        return visibleText
    }

    /// Reports a growing visible character count until the credits are complete or the task is cancelled.
    static func reveal(_ show: (Int) -> Void) async {
        var visibleCharacterCount = 0
        while visibleCharacterCount < text.length {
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
                text.length
            )
            show(visibleCharacterCount)
        }
    }
}
