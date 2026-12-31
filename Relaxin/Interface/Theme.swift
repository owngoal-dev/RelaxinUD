//
//  Theme.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

enum Theme {
    static let accent = UIColor.accent
    static let foreground = UIColor.label
    static let secondaryForeground = UIColor.secondaryLabel
    static let background = UIColor.systemBackground
    static let failureBackground = UIColor(red: 0.72, green: 0, blue: 0, alpha: 1)

    // The terminal keeps its colors in light and dark.
    static let terminalAccent = UIColor(red: 37 / 255, green: 188 / 255, blue: 36 / 255, alpha: 1)
    static let terminalDanger = UIColor(red: 194 / 255, green: 54 / 255, blue: 33 / 255, alpha: 1)
    static let terminalDim = UIColor(red: 129 / 255, green: 131 / 255, blue: 131 / 255, alpha: 1)

    static let pagePadding: CGFloat = 24
    static let maximumContentWidth: CGFloat = 520

    static let fontSize: CGFloat = 14
    static let font = UIFont.monospacedSystemFont(ofSize: fontSize, weight: .regular)
    static let boldFont = UIFont.monospacedSystemFont(ofSize: fontSize, weight: .bold)
}
