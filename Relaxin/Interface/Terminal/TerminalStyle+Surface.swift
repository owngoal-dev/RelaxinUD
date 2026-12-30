//
//  TerminalStyle+Surface.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import SwiftUI
import UIKit

@MainActor
extension TerminalStyle {
    static func configure(
        _ view: TerminalView,
        colorScheme: SwiftUI.ColorScheme
    ) {
        view.backgroundColor = .clear
        view.isOpaque = false
        view.showsHorizontalScrollIndicator = false
        view.showsVerticalScrollIndicator = false
        view.linkReporting = .explicit
        view.linkHighlightMode = .always
        view.allowMouseReporting = false
        applyColors(to: view, colorScheme: colorScheme)
    }

    static func applyColors(
        to view: TerminalView,
        colorScheme: SwiftUI.ColorScheme
    ) {
        let traits = UITraitCollection(
            userInterfaceStyle: colorScheme == .dark ? .dark : .light
        )
        view.nativeBackgroundColor = .clear
        view.nativeForegroundColor = UIColor.label.resolvedColor(with: traits)
        view.caretColor = UIColor.accent.resolvedColor(with: traits)
        view.caretTextColor = UIColor.systemBackground.resolvedColor(with: traits)
    }
}
