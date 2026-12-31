//
//  FailureView.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

final class FailureView: UIView {
    private enum Action: Hashable {
        case copy
    }

    private let failure: EngineSession.Failure
    private let resourceBundle: Bundle

    init(failure: EngineSession.Failure, resourceBundle: Bundle) {
        self.failure = failure
        self.resourceBundle = resourceBundle
        super.init(frame: .zero)
        backgroundColor = Theme.failureBackground

        let scrollView = UIScrollView()
        // The report must not start under the status bar, not even when it is short.
        scrollView.contentInsetAdjustmentBehavior = .always
        scrollView.indicatorStyle = .white

        let messageLabel = UILabel()
        messageLabel.numberOfLines = 0
        messageLabel.font = Theme.font
        messageLabel.textColor = .white
        messageLabel.text = message
        messageLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        let optionList = OptionListView<Action>(style: .failure)
        optionList.onSelect = { [weak self] action in
            switch action {
            case .copy:
                self?.copyReport()
            }
        }
        optionList.apply(
            OptionListContent(
                entries: [
                    OptionListItem(
                        id: .copy,
                        title: String(
                            localized: "Copy Error Information",
                            bundle: resourceBundle
                        )
                    ),
                ]
            )
        )

        addSubview(scrollView)
        scrollView.addSubview(messageLabel)
        scrollView.addSubview(optionList)
        for view in [scrollView, messageLabel, optionList] {
            view.translatesAutoresizingMaskIntoConstraints = false
        }

        let content = scrollView.contentLayoutGuide
        let padding = Theme.pagePadding
        let fillsWidth = messageLabel.trailingAnchor.constraint(
            equalTo: content.trailingAnchor,
            constant: -padding
        )
        fillsWidth.priority = .defaultHigh
        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: bottomAnchor),
            content.widthAnchor.constraint(equalTo: scrollView.safeAreaLayoutGuide.widthAnchor),

            messageLabel.topAnchor.constraint(equalTo: content.topAnchor, constant: padding),
            messageLabel.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: padding),
            messageLabel.widthAnchor.constraint(lessThanOrEqualToConstant: Theme.maximumContentWidth),
            messageLabel.trailingAnchor.constraint(
                lessThanOrEqualTo: content.trailingAnchor,
                constant: -padding
            ),
            fillsWidth,

            optionList.topAnchor.constraint(equalTo: messageLabel.bottomAnchor, constant: 24),
            optionList.leadingAnchor.constraint(
                equalTo: messageLabel.leadingAnchor,
                constant: -OptionListLayout.markerGutter
            ),
            optionList.trailingAnchor.constraint(equalTo: messageLabel.trailingAnchor),
            optionList.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -padding),
        ])
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    private var message: String {
        """
        :(

        \(String(localized: "A problem has been detected and Relaxin stopped the setup engine.", bundle: resourceBundle))
        \(String(localized: "Review the recovery guidance below before trying again.", bundle: resourceBundle))

        \(failure.report)

        \(String(localized: "Choose an option below.", bundle: resourceBundle))
        """
    }

    private func copyReport() {
        UIPasteboard.general.string = failure.report
        AppLog.info(Self.self, "failure report copied to clipboard")
    }
}
