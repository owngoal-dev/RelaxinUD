//
//  ModalPresenter.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

struct AlertAction {
    let title: String
    var style = UIAlertAction.Style.default
    var isPreferred = false
    var handler: () -> Void = {}
}

/// Shows the alerts and share sheets of one screen, one at a time.
@MainActor
final class ModalPresenter {
    private static let retryInterval: TimeInterval = 0.25

    private weak var host: UIViewController?
    private let onChange: () -> Void
    /// The alert on screen, or the one that waits for its turn.
    private var alert: UIAlertController?
    private weak var shareSheet: ShareSheetController?

    /// Whether something covers the screen or is about to.
    var isActive: Bool {
        alert != nil || shareSheet != nil
    }

    init(host: UIViewController, onChange: @escaping () -> Void) {
        self.host = host
        self.onChange = onChange
    }

    /// Replaces the current alert, if there is one.
    func presentAlert(title: String, message: String, actions: [AlertAction]) {
        let replacedAlert = alert
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        for action in actions {
            let alertAction = UIAlertAction(title: action.title, style: action.style) { [weak self, weak alert] _ in
                self?.finish(alert)
                action.handler()
            }
            alert.addAction(alertAction)
            if action.isPreferred {
                alert.preferredAction = alertAction
            }
        }
        self.alert = alert
        onChange()

        if let replacedAlert, !replacedAlert.isBeingDismissed {
            replacedAlert.presentingViewController?.dismiss(animated: true)
        }
        presentWaitingAlert()
    }

    /// Clears the screen of alerts and share sheets.
    func dismiss() {
        guard isActive else { return }
        let modals: [UIViewController?] = [alert, shareSheet]
        alert = nil
        shareSheet = nil
        for modal in modals.compactMap(\.self) where !modal.isBeingDismissed {
            modal.presentingViewController?.dismiss(animated: true)
        }
        onChange()
    }

    /// Call it when the screen appears: an alert can be due before that.
    func presentWaitingAlert() {
        // The share sheet calls back when it is gone.
        guard let alert,
              alert.presentingViewController == nil,
              shareSheet == nil,
              let host,
              host.viewIfLoaded?.window != nil
        else {
            return
        }
        guard host.presentedViewController == nil else {
            // Something else is on its way out, or belongs to a parent of the host.
            DispatchQueue.main.asyncAfter(deadline: .now() + Self.retryInterval) { [weak self] in
                self?.presentWaitingAlert()
            }
            return
        }
        host.present(alert, animated: true)
    }

    func presentShareSheet(for url: URL, from sourceView: UIView) {
        guard !isActive, let host, host.presentedViewController == nil else { return }
        let shareSheet = ShareSheetController(
            activityItems: [url],
            applicationActivities: nil
        )
        shareSheet.onDismiss = { [weak self] in
            self?.shareSheet = nil
            self?.onChange()
            self?.presentWaitingAlert()
        }
        shareSheet.completionWithItemsHandler = { [weak shareSheet] _, _, _, _ in
            shareSheet?.reportDismissal()
        }
        // iPad shows the sheet as a popover, which needs an anchor.
        shareSheet.popoverPresentationController?.sourceView = sourceView
        shareSheet.popoverPresentationController?.sourceRect = sourceView.bounds
        self.shareSheet = shareSheet
        onChange()
        host.present(shareSheet, animated: true)
    }

    private func finish(_ alert: UIAlertController?) {
        guard let alert, self.alert === alert else { return }
        self.alert = nil
        onChange()
    }
}

/// Reports its dismissal once, however it comes about.
private final class ShareSheetController: UIActivityViewController {
    var onDismiss: (() -> Void)?

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        reportDismissal()
    }

    /// Does nothing while an activity only covers the sheet, or has returned to it.
    func reportDismissal() {
        guard isBeingDismissed || presentingViewController == nil else { return }
        let onDismiss = onDismiss
        self.onDismiss = nil
        DispatchQueue.main.async {
            onDismiss?()
        }
    }
}
