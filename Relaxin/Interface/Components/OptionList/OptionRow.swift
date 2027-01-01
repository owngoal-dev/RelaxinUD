//
//  OptionRow.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

/// Compact row whose marker keeps a stable four-point gap from the label.
final class OptionRow: UIControl {
    enum Marker {
        case none
        case selection
        case loading
    }

    private let markerView = UIImageView()
    private let titleLabel = UILabel()
    private var marker = Marker.none

    init() {
        super.init(frame: .zero)
        isAccessibilityElement = true
        accessibilityTraits = .button

        markerView.contentMode = .center
        // The marker keeps its color behind an alert, as the title does.
        markerView.tintAdjustmentMode = .normal
        titleLabel.numberOfLines = 1
        // The end of a title can be the state of an option.
        titleLabel.lineBreakMode = .byTruncatingMiddle
        for subview in [markerView, titleLabel] {
            subview.translatesAutoresizingMaskIntoConstraints = false
            addSubview(subview)
        }
        NSLayoutConstraint.activate([
            markerView.leadingAnchor.constraint(equalTo: leadingAnchor),
            markerView.centerYAnchor.constraint(equalTo: centerYAnchor),
            markerView.widthAnchor.constraint(equalToConstant: OptionListLayout.markerWidth),
            titleLabel.leadingAnchor.constraint(
                equalTo: markerView.trailingAnchor,
                constant: OptionListLayout.markerSpacing
            ),
            titleLabel.trailingAnchor.constraint(equalTo: trailingAnchor),
            titleLabel.topAnchor.constraint(
                equalTo: topAnchor,
                constant: OptionListLayout.rowVerticalPadding
            ),
            titleLabel.bottomAnchor.constraint(
                equalTo: bottomAnchor,
                constant: -OptionListLayout.rowVerticalPadding
            ),
        ])
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override var isEnabled: Bool {
        didSet {
            accessibilityTraits = isEnabled ? .button : [.button, .notEnabled]
        }
    }

    func configure(
        title: String,
        font: UIFont,
        color: UIColor,
        marker: Marker,
        markerColor: UIColor
    ) {
        titleLabel.text = title
        titleLabel.font = font
        titleLabel.textColor = color
        accessibilityLabel = title
        markerView.tintColor = markerColor

        guard marker != self.marker else { return }
        self.marker = marker
        markerView.image = marker.image
        restartMarkerAnimation()
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        restartMarkerAnimation()
    }

    override func accessibilityActivate() -> Bool {
        guard isEnabled else { return false }
        sendActions(for: .touchUpInside)
        return true
    }

    private func restartMarkerAnimation() {
        markerView.layer.removeAllAnimations()
        guard window != nil, let animation = marker.animation else { return }
        animation.duration = 1
        animation.repeatCount = .infinity
        // The app must find the animation still running when it comes back from the background.
        animation.isRemovedOnCompletion = false
        // Markers follow the clock, so the blink keeps its beat while the selection moves.
        animation.timeOffset = Date.timeIntervalSinceReferenceDate
            .truncatingRemainder(dividingBy: animation.duration)
        markerView.layer.add(animation, forKey: "marker")
    }
}

private extension OptionRow.Marker {
    var image: UIImage? {
        switch self {
        case .none:
            nil
        case .selection:
            Self.symbol("play.fill", size: Theme.fontSize * 0.5)
        case .loading:
            Self.symbol("hourglass", size: Theme.fontSize * 0.75)
        }
    }

    var animation: CAPropertyAnimation? {
        switch self {
        case .none:
            return nil
        case .selection:
            let blink = CAKeyframeAnimation(keyPath: "opacity")
            blink.calculationMode = .discrete
            blink.values = [1, 0]
            blink.keyTimes = [0, 0.5, 1]
            return blink
        case .loading:
            let rotation = CABasicAnimation(keyPath: "transform.rotation.z")
            rotation.fromValue = 0
            rotation.toValue = 2 * CGFloat.pi
            return rotation
        }
    }

    static func symbol(_ name: String, size: CGFloat) -> UIImage? {
        UIImage(
            systemName: name,
            withConfiguration: UIImage.SymbolConfiguration(pointSize: size, weight: .regular)
        )
    }
}
