//
//  OptionListStyle.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

enum OptionListLayout {
    static let markerWidth = Theme.fontSize
    static let markerSpacing: CGFloat = 4
    static let markerGutter = markerWidth + markerSpacing
    static let rowVerticalPadding: CGFloat = 4
    static let rowSpacing: CGFloat = 10
}

struct OptionListStyle {
    let foreground: UIColor
    let secondaryForeground: UIColor
    let accent: UIColor

    static let standard = OptionListStyle(
        foreground: Theme.foreground,
        secondaryForeground: Theme.secondaryForeground,
        accent: Theme.accent
    )

    static let failure = OptionListStyle(
        foreground: .white,
        secondaryForeground: .white,
        accent: .white
    )
}
