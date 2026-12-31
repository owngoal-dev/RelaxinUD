//
//  TerminalLineRenderer.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

/// Draws the parts of terminal text that a font would leave with gaps: the banner, rules and guides.
final class TerminalLineRenderer: TextLabel.LineRenderer {
    /// Columns that a guide and the space after it take up.
    static let guideColumns = 5
    private static let guideColumn: CGFloat = 2.5
    private static let guideEndColumn: CGFloat = 4
    private static let strokeWidth: CGFloat = 1

    override func drawBackground(
        of line: CTLine,
        at index: Int,
        in context: CGContext,
        layout: TextLabel.Layout
    ) {
        guard let run = line.runs.first(where: { $0.attributes[.terminalGuide] != nil }),
              let value = run.attributes[.terminalGuide] as? Int,
              let guide = TerminalStyle.Guide(rawValue: value)
        else {
            return
        }
        let text = layout.attributedString.string as NSString
        let start = CTLineGetStringRange(line).location
        let startsDetail = start == 0 || text.character(at: start - 1) == 0x0A
        let cell = Self.firstCell(ofLine: index, in: layout)
        let x = Self.guideColumn * TerminalStyle.columnWidth

        context.setFillColor(run.color)
        if guide == .branch || startsDetail {
            let bottom = guide == .branch ? cell.minY : cell.midY
            fill(
                CGRect(
                    x: x - Self.strokeWidth / 2,
                    y: bottom,
                    width: Self.strokeWidth,
                    height: cell.maxY - bottom
                ),
                in: context
            )
        }
        if startsDetail {
            fill(
                CGRect(
                    x: x,
                    y: cell.midY - Self.strokeWidth / 2,
                    width: Self.guideEndColumn * TerminalStyle.columnWidth - x,
                    height: Self.strokeWidth
                ),
                in: context
            )
        }
    }

    override func drawGlyphs(
        of line: CTLine,
        at index: Int,
        in context: CGContext,
        layout: TextLabel.Layout
    ) {
        let runs = line.runs
        guard runs.contains(where: \.isDrawnByHand) else {
            super.drawGlyphs(of: line, at: index, in: context, layout: layout)
            return
        }

        let origin = context.textPosition
        let cell = Self.firstCell(ofLine: index, in: layout)
        let lineStart = CTLineGetStringRange(line).location
        for run in runs {
            context.setFillColor(run.color)
            if let columns = run.attributes[.terminalRule] as? Int {
                fill(
                    CGRect(
                        x: origin.x,
                        y: cell.midY - Self.strokeWidth / 2,
                        width: CGFloat(columns) * TerminalStyle.columnWidth,
                        height: Self.strokeWidth
                    ),
                    in: context
                )
            } else if run.attributes[.terminalBlocks] != nil {
                let text = layout.attributedString.string as NSString
                for offset in 0 ..< run.range.length {
                    let location = run.range.location + offset
                    let column = CGFloat(location - lineStart)
                    fillBlock(
                        text.character(at: location),
                        in: cell.offsetBy(dx: column * TerminalStyle.columnWidth, dy: 0),
                        of: context
                    )
                }
            } else {
                context.textPosition = origin
                CTRunDraw(run.run, context, CFRange())
            }
        }
    }

    /// In the coordinates of CoreText: the origin is at the bottom.
    private static func firstCell(ofLine index: Int, in layout: TextLabel.Layout) -> CGRect {
        CGRect(
            x: 0,
            y: layout.containerSize.height - CGFloat(index + 1) * TerminalStyle.lineHeight,
            width: TerminalStyle.columnWidth,
            height: TerminalStyle.lineHeight
        )
    }

    private func fillBlock(_ character: unichar, in cell: CGRect, of context: CGContext) {
        let halves = cell.divided(atDistance: cell.height / 2, from: .minYEdge)
        switch character {
        case 0x2580:
            fill(halves.remainder, in: context)
        case 0x2584:
            fill(halves.slice, in: context)
        case 0x2588:
            fill(cell, in: context)
        default:
            break
        }
    }

    /// Edges on the pixel grid keep neighbors free of seams.
    private func fill(_ rect: CGRect, in context: CGContext) {
        let device = context.convertToDeviceSpace(rect)
        let minX = device.minX.rounded()
        let minY = device.minY.rounded()
        let aligned = CGRect(
            x: minX,
            y: minY,
            width: max(1, device.maxX.rounded() - minX),
            height: max(1, device.maxY.rounded() - minY)
        )
        context.fill(context.convertToUserSpace(aligned))
    }
}

private struct StyledRun {
    let run: CTRun
    let attributes: [NSAttributedString.Key: Any]

    var range: CFRange {
        CTRunGetStringRange(run)
    }

    var color: CGColor {
        (attributes[.foregroundColor] as? UIColor ?? Theme.foreground).cgColor
    }

    var isDrawnByHand: Bool {
        attributes[.terminalBlocks] != nil || attributes[.terminalRule] != nil
    }
}

private extension CTLine {
    var runs: [StyledRun] {
        let runs = CTLineGetGlyphRuns(self) as? [CTRun] ?? []
        return runs.map { run in
            StyledRun(
                run: run,
                attributes: CTRunGetAttributes(run) as? [NSAttributedString.Key: Any] ?? [:]
            )
        }
    }
}
