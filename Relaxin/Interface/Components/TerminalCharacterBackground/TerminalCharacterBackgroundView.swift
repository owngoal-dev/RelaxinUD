//
//  TerminalCharacterBackgroundView.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

/// The faint pattern of words behind the terminal, still or in motion.
final class TerminalCharacterBackgroundView: UIView {
    private let staticView = UIImageView(image: TerminalCharacterBackgroundImage.current)
    private var liveView: LiveTerminalCharacterView?

    /// Fades between the two when it is set in an animation.
    var isLive = false {
        didSet {
            guard isLive != oldValue else { return }
            if isLive {
                showLiveView()
            } else {
                liveView?.removeFromSuperview()
                liveView = nil
                staticView.alpha = 1
            }
        }
    }

    init() {
        super.init(frame: .zero)
        clipsToBounds = true
        isUserInteractionEnabled = false
        accessibilityElementsHidden = true

        staticView.contentMode = .scaleAspectFill
        staticView.tintColor = Theme.foreground
        addSubview(staticView)
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        staticView.frame = bounds
        liveView?.frame = bounds
    }

    private func showLiveView() {
        let liveView = LiveTerminalCharacterView(frame: bounds)
        self.liveView = liveView
        UIView.performWithoutAnimation {
            liveView.alpha = 0
            addSubview(liveView)
            liveView.layoutIfNeeded()
        }
        liveView.alpha = 1
        staticView.alpha = 0
    }
}
