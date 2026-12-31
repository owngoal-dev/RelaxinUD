//
//  TerminalView.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

/// Read-only text in the look of a terminal, for banners and engine output. If the text
/// is taller than the view, its end shows.
final class TerminalView: UIView {
    private let label = TextLabelView()

    var text: NSAttributedString {
        get { label.attributedText }
        set {
            guard newValue != label.attributedText else { return }
            label.attributedText = newValue
            updateAccessibility()
            setNeedsLayout()
        }
    }

    init() {
        super.init(frame: .zero)
        clipsToBounds = true
        isAccessibilityElement = true
        accessibilityTraits = .staticText

        label.lineRenderer = TerminalLineRenderer()
        label.delegate = self
        addSubview(label)
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        let lineHeight = TerminalStyle.lineHeight
        let textHeight = label.sizeThatFits(CGSize(width: bounds.width, height: 0)).height
        let height = (textHeight / lineHeight).rounded() * lineHeight
        let visibleHeight = (bounds.height / lineHeight).rounded(.down) * lineHeight
        label.frame = CGRect(
            x: 0,
            y: min(0, visibleHeight - height),
            width: bounds.width,
            height: height
        )
    }

    private func updateAccessibility() {
        let text = text
        let range = NSRange(location: 0, length: text.length)

        let spokenText = NSMutableString()
        text.enumerateAttributes(in: range) { attributes, range, _ in
            guard attributes[.terminalBlocks] == nil, attributes[.terminalRule] == nil else { return }
            spokenText.append((text.string as NSString).substring(with: range))
        }
        accessibilityLabel = spokenText.trimmingCharacters(in: .whitespacesAndNewlines)

        var actions: [UIAccessibilityCustomAction] = []
        text.enumerateAttribute(.link, in: range) { value, range, _ in
            guard let destination = value as? URL else { return }
            actions.append(
                UIAccessibilityCustomAction(name: (text.string as NSString).substring(with: range)) { _ in
                    UIApplication.shared.open(destination)
                    return true
                }
            )
        }
        accessibilityCustomActions = actions
    }
}

extension TerminalView: TextLabelViewDelegate {
    func textLabelView(
        _: TextLabelView,
        didTapHighlightRegion region: TextLabel.HighlightRegion,
        at _: CGPoint
    ) {
        guard let destination = region.linkURL else { return }
        UIApplication.shared.open(destination)
    }
}
