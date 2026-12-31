//
//  TerminalCharacterBackgroundImage.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

/// Rasterizes the terminal character pattern once, at screen resolution.
///
/// The pattern is static, so it is drawn a single time at launch and scaled with
/// aspect fill afterwards instead of being re-resolved every frame.
///
/// Glyphs are baked as a template mask rather than in a concrete color, so the
/// one bitmap keeps following `Theme.foreground` across appearance changes.
@MainActor
enum TerminalCharacterBackgroundImage {
    static let current = render()

    /// Warms the bitmap before the first frame that needs it.
    static func prepare() {
        _ = current
    }

    private static func render() -> UIImage {
        // One main-thread screen snapshot feeds both the canvas extent and the
        // point-to-pixel conversion below.
        let screen = UIScreen.main
        let pixelSize = screen.nativeBounds.size
        let scale = screen.nativeScale

        let format = UIGraphicsImageRendererFormat.preferred()
        format.scale = 1
        format.opaque = false

        let image = UIGraphicsImageRenderer(size: pixelSize, format: format).image { _ in
            drawCharacters(size: pixelSize, scale: scale)
        }
        return image.withRenderingMode(.alwaysTemplate)
    }

    /// Every input is in pixels; point-based theme metrics are converted with `scale`.
    private static func drawCharacters(size: CGSize, scale: CGFloat) {
        let pattern = TerminalCharacterPattern(size: size, scale: scale)
        let characters = NSAttributedString(
            string: "relaxin",
            attributes: [
                .font: UIFont.monospacedSystemFont(ofSize: pattern.fontSize, weight: .regular),
                .foregroundColor: UIColor.white,
            ]
        )
        // `draw(at:)` anchors top-left, the pattern anchors leading-center.
        let verticalAnchorOffset = characters.size().height / 2

        pattern.forEachWord { point in
            characters.draw(at: CGPoint(x: point.x, y: point.y - verticalAnchorOffset))
        }
    }
}
