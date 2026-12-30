//
//  HardwareButtonEventMonitor.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation
import UIKit

enum HardwareButtonAction {
    case primary
    case secondary
}

enum HardwareButtonEvent {
    case began(HardwareButtonAction)
    case ended(HardwareButtonAction)
    case cancelled
}

@MainActor
final class HardwareButtonEventMonitor {
    static let interactionNotification = Notification.Name("RelaxinHardwareButtonInteraction")

    typealias Handler = (HardwareButtonEvent) -> Void

    @MainActor
    protocol Backend: AnyObject {
        func start()
        func stop()
    }

    private let backend: any Backend

    init(
        attachedTo view: UIView,
        handler: @escaping Handler
    ) {
        let forwardEvent: Handler = { event in
            switch event {
            case .began, .ended:
                NotificationCenter.default.post(name: Self.interactionNotification, object: nil)
            case .cancelled:
                break
            }
            handler(event)
        }
        if #available(iOS 17.2, *),
           let sceneBackend = SceneBackend(view: view, handler: forwardEvent)
        {
            // On 17.3.1, SpringBoard rejects the legacy registration for non-Apple apps.
            backend = sceneBackend
            AppLog.info(Self.self, "using scene volume button backend")
        } else {
            backend = PrivateBackend(handler: forwardEvent)
            AppLog.info(Self.self, "using private volume button backend")
        }
    }

    func start() {
        backend.start()
    }

    func stop() {
        backend.stop()
    }
}
