//
//  HomeViewController+Actions.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

extension HomeViewController {
    func startEngine(removesJailbreak: Bool) {
        guard screen != .engine, case .idle = engineSession.phase else {
            AppLog.info(
                Self.self,
                "start engine skipped screen=\(screen) phase=\(engineSession.phase)"
            )
            return
        }

        let target = JailbreakTarget.current
        let manifest: EngineSession.Manifest
        do {
            manifest = try configuration.manifest(
                for: target,
                removesJailbreak: removesJailbreak,
                bootLogoUsesDarkAppearance: bootLogoUsesDarkAppearance
            )
        } catch {
            let message = if let confirmationError = error as? JailbreakTarget.ConfirmationError {
                confirmationError.localizedDescription(in: runtime.resourceBundle)
            } else {
                error.localizedDescription
            }
            AppLog.error(Self.self, "target confirmation failed: \(message)")
            present(
                Presentation.Alert(
                    title: String(
                        localized: "Unsupported Target",
                        bundle: runtime.resourceBundle
                    ),
                    message: message
                )
            )
            return
        }

        AppLog.info(Self.self, "target confirmed \(target.logDescription)")
        // What is still due must not become a part of the transition.
        view.layoutIfNeeded()
        let transition = UIViewPropertyAnimator(
            duration: 0,
            timingParameters: UISpringTimingParameters(response: 0.5)
        )
        transition.addAnimations { [self] in
            screen = .engine
            view.layoutIfNeeded()
        }
        transition.startAnimation()
        // Starting work must not depend on the transition.
        engineSession.start(
            manifest: manifest,
            onSuccess: { [weak self] in
                guard let self, removesJailbreak else { return }
                present(.jailbreakRemovalComplete(in: runtime.resourceBundle))
            }
        )
    }

    func restartDeviceAfterRemoval() {
        Task {
            do {
                try await engineSession.restartDevice()
            } catch {
                AppLog.error(Self.self, "device restart failed: \(error.localizedDescription)")
                present(
                    Presentation.Alert(
                        title: String(
                            localized: "Restart Device failed.",
                            bundle: runtime.resourceBundle
                        ),
                        message: error.localizedDescription,
                        kind: .suspendsApplication
                    )
                )
            }
        }
    }

    func suspendApplication() {
        UIApplication.shared.perform(NSSelectorFromString("suspend"))
    }
}

private extension UISpringTimingParameters {
    /// A spring without bounce. The response is the duration that one feels.
    convenience init(response: CGFloat) {
        let frequency = 2 * CGFloat.pi / response
        self.init(
            mass: 1,
            stiffness: frequency * frequency,
            damping: 2 * frequency,
            initialVelocity: .zero
        )
    }
}
