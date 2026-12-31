//
//  TerminalStyle.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

/// Builds the text of a `TerminalView`: monospaced, in columns, with lines of one height.
@MainActor
enum TerminalStyle {
    enum Guide: Int {
        /// A detail with more of them below.
        case branch
        case last
    }

    static let lineHeight = ceil(Theme.font.lineHeight)
    static let columnWidth: CGFloat = {
        let scale = UIScreen.main.scale
        let advance = NSAttributedString(string: "0", attributes: [.font: Theme.font]).size().width
        return (advance * scale).rounded() / scale
    }()

    static func plain(_ text: String) -> NSAttributedString {
        styled(text, color: Theme.foreground)
    }

    static func bold(_ text: String) -> NSAttributedString {
        styled(text, font: Theme.boldFont, color: Theme.foreground)
    }

    static func dim(_ text: String) -> NSAttributedString {
        styled(text, color: Theme.terminalDim)
    }

    static func accent(_ text: String) -> NSAttributedString {
        styled(text, color: Theme.terminalAccent)
    }

    static func danger(_ text: String) -> NSAttributedString {
        styled(text, color: Theme.terminalDanger)
    }

    static func link(_ text: String, destination: URL) -> NSAttributedString {
        let link = NSMutableAttributedString(attributedString: accent(text))
        link.addAttributes(
            [
                .link: destination,
                .underlineStyle: NSUnderlineStyle([.single, .patternDot]).rawValue,
            ],
            range: NSRange(location: 0, length: link.length)
        )
        return link
    }

    /// Block elements, drawn as cells without gaps between the lines.
    static func blocks(_ text: String, color: UIColor = Theme.foreground) -> NSAttributedString {
        let blocks = NSMutableAttributedString(attributedString: styled(text, color: color))
        blocks.addAttribute(.terminalBlocks, value: true, range: NSRange(location: 0, length: blocks.length))
        return blocks
    }

    static let caret = blocks("█", color: Theme.accent)

    /// A horizontal line. The text only gives it its width.
    static func rule(columns: Int) -> NSAttributedString {
        let rule = NSMutableAttributedString(
            attributedString: dim(String(repeating: "─", count: columns))
        )
        rule.addAttribute(.terminalRule, value: columns, range: NSRange(location: 0, length: rule.length))
        return rule
    }

    /// Lines up what follows a tab, and what wraps, at a column.
    static func indented(_ text: NSAttributedString, toColumn column: Int) -> NSAttributedString {
        let indent = CGFloat(column) * columnWidth
        let style = makeParagraphStyle()
        style.headIndent = indent
        style.tabStops = [NSTextTab(textAlignment: .left, location: indent)]
        return applying(style, to: text)
    }

    /// A line below a heading, tied to it by a guide.
    static func detail(_ text: String, guide: Guide) -> NSAttributedString {
        let indent = CGFloat(TerminalLineRenderer.guideColumns) * columnWidth
        let style = makeParagraphStyle()
        style.firstLineHeadIndent = indent
        style.headIndent = indent
        let detail = NSMutableAttributedString(attributedString: applying(style, to: dim(text)))
        detail.addAttribute(.terminalGuide, value: guide.rawValue, range: NSRange(location: 0, length: detail.length))
        return detail
    }

    static func joined(_ lines: [NSAttributedString]) -> NSAttributedString {
        let text = NSMutableAttributedString()
        for (index, line) in lines.enumerated() {
            if index > 0 {
                text.append(lineBreak)
            }
            text.append(line)
        }
        return text
    }

    private static let lineBreak = plain("\n")
    private static let paragraphStyle = makeParagraphStyle()

    private static func makeParagraphStyle() -> NSMutableParagraphStyle {
        let style = NSMutableParagraphStyle()
        style.minimumLineHeight = lineHeight
        style.maximumLineHeight = lineHeight
        return style
    }

    private static func styled(
        _ text: String,
        font: UIFont = Theme.font,
        color: UIColor
    ) -> NSAttributedString {
        NSAttributedString(
            string: text,
            attributes: [
                .font: font,
                .foregroundColor: color,
                .paragraphStyle: paragraphStyle,
            ]
        )
    }

    private static func applying(
        _ style: NSParagraphStyle,
        to text: NSAttributedString
    ) -> NSAttributedString {
        let result = NSMutableAttributedString(attributedString: text)
        result.addAttribute(.paragraphStyle, value: style, range: NSRange(location: 0, length: result.length))
        return result
    }
}

extension NSAttributedString.Key {
    static let terminalBlocks = NSAttributedString.Key("RelaxinTerminalBlocks")
    static let terminalRule = NSAttributedString.Key("RelaxinTerminalRule")
    static let terminalGuide = NSAttributedString.Key("RelaxinTerminalGuide")
}
