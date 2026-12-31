//
//  HomeContentLayout.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import CoreGraphics

/// Frames of the terminal and the menu inside the safe area.
struct HomeContentLayout {
    static let minimumTopSpacing: CGFloat = 16
    static let terminalHeight: CGFloat = 340
    static let minimumMenuViewportHeight: CGFloat = 150
    static let minimumBottomSpacing: CGFloat = 48
    static let menuTopPadding: CGFloat = 36

    static var minimumMenuLayoutHeight: CGFloat {
        minimumTopSpacing
            + terminalHeight
            + minimumMenuViewportHeight
            + minimumBottomSpacing
    }

    let terminalFrame: CGRect
    /// Missing while the terminal has the screen for itself.
    let menuFrame: CGRect?

    init(bounds: CGRect, showsMenu: Bool, displayScale: CGFloat) {
        func rounded(_ value: CGFloat) -> CGFloat {
            let scale = max(displayScale, 1)
            return (value * scale).rounded() / scale
        }

        let area = bounds.insetBy(dx: Theme.pagePadding, dy: Theme.pagePadding)
        let width = max(0, min(area.width, Theme.maximumContentWidth))
        let x = rounded(area.midX - width / 2)

        guard showsMenu else {
            terminalFrame = CGRect(
                x: x,
                y: area.minY + Self.minimumTopSpacing,
                width: width,
                height: max(
                    Self.terminalHeight,
                    rounded(area.height - Self.minimumTopSpacing - Self.minimumBottomSpacing)
                )
            )
            menuFrame = nil
            return
        }

        // Space that is left over goes to both sides of the terminal in equal parts.
        let expandableHeight = max(0, (area.height - Self.minimumMenuLayoutHeight) / 2)
        terminalFrame = CGRect(
            x: x,
            y: rounded(area.minY + Self.minimumTopSpacing + expandableHeight),
            width: width,
            height: Self.terminalHeight
        )
        // The markers hang to the left of the terminal column.
        menuFrame = CGRect(
            x: x - OptionListLayout.markerGutter,
            y: terminalFrame.maxY,
            width: width + OptionListLayout.markerGutter,
            height: rounded(Self.minimumMenuViewportHeight + expandableHeight)
        )
    }
}
