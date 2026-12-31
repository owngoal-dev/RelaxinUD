//
//  HardwareButtonEventMonitor+SceneBackend.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

extension HardwareButtonEventMonitor {
    @MainActor
    final class SceneBackend: UIView, Backend {
        private static let capturingScenes = NSCountedSet()
        private let handler: Handler
        private weak var hostView: UIView?
        private weak var capturedScene: UIWindowScene?
        private var interaction: (any UIInteraction)?

        init?(view: UIView, handler: @escaping Handler) {
            let configurationsSelector = NSSelectorFromString("_volumeConfigurations")
            let initializer = NSSelectorFromString("initWithConfigurations:delegate:")
            guard let configurationType = NSClassFromString("_UIPhysicalButtonConfiguration") as? NSObject.Type,
                  configurationType.responds(to: configurationsSelector),
                  let interactionType = NSClassFromString("_UIPhysicalButtonInteraction") as? NSObject.Type,
                  interactionType.instancesRespond(to: initializer),
                  let configurations = configurationType.perform(configurationsSelector)?.takeUnretainedValue()
            else {
                return nil
            }

            hostView = view
            self.handler = handler
            super.init(frame: .zero)
            translatesAutoresizingMaskIntoConstraints = false
            isUserInteractionEnabled = false

            // Balance alloc/init's +1 with takeRetainedValue only after initialization.
            guard let allocated = interactionType
                .perform(NSSelectorFromString("alloc"))?
                .takeUnretainedValue() as? NSObject,
                let interaction = allocated
                    .perform(initializer, with: configurations, with: self)?
                    .takeRetainedValue() as? any UIInteraction
            else {
                return nil
            }
            self.interaction = interaction
        }

        @available(*, unavailable)
        required init?(coder _: NSCoder) {
            fatalError("init(coder:) has not been implemented")
        }

        func start() {
            guard let interaction, interaction.view == nil, let hostView else { return }
            NotificationCenter.default.addObserver(
                self,
                selector: #selector(applicationWillResignActive(_:)),
                name: UIApplication.willResignActiveNotification,
                object: nil
            )
            hostView.addSubview(self)
            addInteraction(interaction)
            AppLog.info(HardwareButtonEventMonitor.self, "scene volume button events enabled")
        }

        func stop() {
            handler(.cancelled)
            NotificationCenter.default.removeObserver(self)
            guard let interaction else { return }
            interaction.view?.removeInteraction(interaction)
            removeFromSuperview()
            AppLog.info(HardwareButtonEventMonitor.self, "scene volume button events disabled")
        }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            let scene = window?.windowScene
            guard capturedScene !== scene else { return }
            if let capturedScene {
                Self.capturingScenes.remove(capturedScene)
                if Self.capturingScenes.count(for: capturedScene) == 0 {
                    Self.setVolumeHUDEnabled(true, in: capturedScene)
                }
            }
            capturedScene = scene
            if let scene {
                Self.capturingScenes.add(scene)
                if Self.capturingScenes.count(for: scene) == 1 {
                    // The volume HUD installs its own interaction and steals subsequent presses.
                    Self.setVolumeHUDEnabled(false, in: scene)
                }
            }
        }

        private static func setVolumeHUDEnabled(_ enabled: Bool, in scene: UIWindowScene) {
            let selector = NSSelectorFromString("_setSystemVolumeHUDEnabled:")
            guard scene.responds(to: selector) else { return }
            typealias Setter = @convention(c) (AnyObject, Selector, Bool) -> Void
            let setter = unsafeBitCast(scene.method(for: selector), to: Setter.self)
            setter(scene, selector, enabled)
        }

        @objc(_physicalButtonInteraction:handleAction:withActiveActions:)
        private func physicalButtonInteraction(
            _: NSObject,
            handleAction action: NSObject,
            withActiveActions _: NSArray
        ) {
            guard UIApplication.shared.applicationState == .active,
                  let button = Self.value(of: "_button", on: action),
                  let state = Self.value(of: "_state", on: action)
            else {
                handler(.cancelled)
                return
            }
            let buttonAction: HardwareButtonAction
            switch button {
            case 1: buttonAction = .secondary
            case 2: buttonAction = .primary
            default: return
            }
            switch state {
            case 0: handler(.began(buttonAction))
            case 1: break // Repeats must not restart the coordinator's long-press timer.
            case 2: handler(.ended(buttonAction))
            default: handler(.cancelled)
            }
        }

        private static func value(of name: String, on object: NSObject) -> UInt? {
            let selector = NSSelectorFromString(name)
            guard object.responds(to: selector) else { return nil }
            typealias Getter = @convention(c) (AnyObject, Selector) -> UInt
            let getter = unsafeBitCast(object.method(for: selector), to: Getter.self)
            return getter(object, selector)
        }

        @objc private func applicationWillResignActive(_: Notification) {
            handler(.cancelled)
        }
    }
}
