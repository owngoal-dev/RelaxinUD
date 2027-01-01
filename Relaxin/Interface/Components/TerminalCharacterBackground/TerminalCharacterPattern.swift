//
//  TerminalCharacterPattern.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

/// Where the words of the terminal background go. The live and the static background share it.
struct TerminalCharacterPattern {
    let size: CGSize
    /// How many units of `size` one point is.
    var scale: CGFloat = 1
    var phase: TimeInterval = 0

    var fontSize: CGFloat {
        Theme.fontSize * scale
    }

    /// Calls `draw` with the leading center of each word.
    func forEachWord(_ draw: (CGPoint) -> Void) {
        let rowHeight = fontSize * 1.45
        let columnWidth = fontSize * 5
        let rowCount = Int(size.height / rowHeight) + 3
        let columnCount = Int(size.width / columnWidth) + 3

        for row in 0 ..< rowCount {
            for column in 0 ..< columnCount {
                let x = CGFloat(column) * columnWidth - columnWidth
                let y = CGFloat(row) * rowHeight - rowHeight
                let normalizedX = x / max(size.width, 1) * 2 - 1
                let normalizedY = y / max(size.height, 1) * 2 - 1
                let radialDistance = hypot(normalizedX, normalizedY)
                let horizontalWarp = sin(normalizedY * 7 + phase) * 7 * scale
                let verticalWarp = sin(radialDistance * 8 - phase) * 10 * scale

                draw(CGPoint(x: x + horizontalWarp, y: y + verticalWarp))
            }
        }
    }
}
