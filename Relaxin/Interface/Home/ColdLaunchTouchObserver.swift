//
//  ColdLaunchTouchObserver.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import SwiftUI
import UIKit

/// Observes the first touch anywhere in the window, including controls and sheets.
struct ColdLaunchTouchObserver: UIViewRepresentable {
    let onTouch: () -> Void

    func makeUIView(context _: Context) -> ObserverView {
        let view = ObserverView(frame: .zero)
        view.translatesAutoresizingMaskIntoConstraints = false
        view.isUserInteractionEnabled = false
        view.recognizer.onTouch = onTouch
        return view
    }

    func updateUIView(_ view: ObserverView, context _: Context) {
        view.recognizer.onTouch = onTouch
    }

    static func dismantleUIView(_ view: ObserverView, coordinator _: Void) {
        view.recognizer.view?.removeGestureRecognizer(view.recognizer)
    }

    final class ObserverView: UIView {
        let recognizer = TouchRecognizer(target: nil, action: nil)

        override func didMoveToWindow() {
            super.didMoveToWindow()
            recognizer.view?.removeGestureRecognizer(recognizer)
            recognizer.cancelsTouchesInView = false
            recognizer.delaysTouchesBegan = false
            recognizer.delaysTouchesEnded = false
            window?.addGestureRecognizer(recognizer)
        }
    }

    final class TouchRecognizer: UIGestureRecognizer {
        var onTouch: (() -> Void)?

        override func touchesBegan(_: Set<UITouch>, with _: UIEvent) {
            // Fail immediately so the observed touch retains its normal behavior.
            state = .failed
            onTouch?()
        }

        override func canPrevent(_: UIGestureRecognizer) -> Bool {
            false
        }

        override func canBePrevented(by _: UIGestureRecognizer) -> Bool {
            false
        }
    }
}
