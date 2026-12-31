//
//  HomeContentView.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

/// Terminal on top, menu below, centered around the middle of the screen.
final class HomeContentView<Action: Hashable>: UIView {
    let terminalView = TerminalView()

    var onSelectMenuItem: (Action) -> Void {
        get { menuView.onSelect }
        set { menuView.onSelect = newValue }
    }

    var onShareMenuItem: (URL, UIView) -> Void {
        get { menuView.onShare }
        set { menuView.onShare = newValue }
    }

    private let characterBackgroundView = TerminalCharacterBackgroundView()
    /// Starts with some width, which the rows need before the first layout.
    private let menuScrollView = MenuScrollView(
        frame: CGRect(x: 0, y: 0, width: Theme.maximumContentWidth, height: 0)
    )
    private let menuView = OptionListView<Action>()
    private var showsMenu = true
    /// The row to bring to the middle of the menu once its frame is known.
    private weak var rowToReveal: UIView?

    init() {
        super.init(frame: .zero)
        backgroundColor = Theme.background

        let characterBackgroundContainer = UIView()
        characterBackgroundContainer.alpha = 0.05
        characterBackgroundContainer.isUserInteractionEnabled = false
        characterBackgroundContainer.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        characterBackgroundView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        characterBackgroundContainer.addSubview(characterBackgroundView)

        menuScrollView.contentInsetAdjustmentBehavior = .never
        menuScrollView.showsVerticalScrollIndicator = false
        menuScrollView.showsHorizontalScrollIndicator = false
        menuView.translatesAutoresizingMaskIntoConstraints = false
        menuView.onSelectionChange = { [weak self] row in
            self?.rowToReveal = row
            self?.setNeedsLayout()
        }
        menuScrollView.addSubview(menuView)

        addSubview(characterBackgroundContainer)
        addSubview(terminalView)
        addSubview(menuScrollView)

        let menuContent = menuScrollView.contentLayoutGuide
        NSLayoutConstraint.activate([
            menuView.topAnchor.constraint(
                equalTo: menuContent.topAnchor,
                constant: HomeContentLayout.menuTopPadding
            ),
            menuView.leadingAnchor.constraint(equalTo: menuContent.leadingAnchor),
            menuView.trailingAnchor.constraint(equalTo: menuContent.trailingAnchor),
            menuView.bottomAnchor.constraint(equalTo: menuContent.bottomAnchor),
            menuView.widthAnchor.constraint(equalTo: menuScrollView.frameLayoutGuide.widthAnchor),
        ])
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    /// Set in an animation, it moves the terminal and fades the menu.
    func apply(_ content: HomeContent<Action>) {
        isUserInteractionEnabled = content.menu.isEnabled
        characterBackgroundView.isLive = content.rendersTerminalBackgroundActively
        terminalView.text = content.terminalText

        if content.showsMenu {
            menuView.apply(content.menu)
        } else {
            // The last entries stay for the fade.
            menuView.cancelPendingAction()
        }
        menuView.isVolumeButtonInputEnabled = content.showsMenu && content.isVolumeButtonInputEnabled

        guard content.showsMenu != showsMenu else { return }
        showsMenu = content.showsMenu
        menuScrollView.alpha = showsMenu ? 1 : 0
        menuScrollView.isUserInteractionEnabled = showsMenu
        menuScrollView.accessibilityElementsHidden = !showsMenu
        setNeedsLayout()
    }

    override func safeAreaInsetsDidChange() {
        super.safeAreaInsetsDidChange()
        setNeedsLayout()
    }

    override func layoutSubviews() {
        super.layoutSubviews()

        let layout = HomeContentLayout(
            bounds: bounds.inset(by: safeAreaInsets),
            showsMenu: showsMenu,
            displayScale: traitCollection.displayScale
        )
        // The terminal draws for its new size at once, so only its position may animate.
        if terminalView.bounds.size != layout.terminalFrame.size {
            UIView.performWithoutAnimation {
                terminalView.frame.size = layout.terminalFrame.size
                terminalView.layoutIfNeeded()
            }
        }
        terminalView.frame.origin = layout.terminalFrame.origin

        if let menuFrame = layout.menuFrame {
            menuScrollView.frame = menuFrame
            revealSelectedRow()
        }
    }

    private func revealSelectedRow() {
        guard let row = rowToReveal else { return }
        rowToReveal = nil
        // During a layout pass, each container has to be asked by itself, from the outside in.
        for container in [menuScrollView, menuView, row.superview] {
            container?.layoutIfNeeded()
        }
        let rowFrame = row.convert(row.bounds, to: menuScrollView)
        let viewportHeight = menuScrollView.bounds.height
        let maximumOffset = max(0, menuScrollView.contentSize.height - viewportHeight)
        let offset = min(max(0, rowFrame.midY - viewportHeight / 2), maximumOffset)
        menuScrollView.contentOffset = CGPoint(x: 0, y: offset)
    }
}

private final class MenuScrollView: UIScrollView {
    /// Lets a drag scroll the menu even if it starts on a row.
    override func touchesShouldCancel(in _: UIView) -> Bool {
        true
    }
}
