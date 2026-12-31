//
//  HomeView+Actions.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import SwiftUI
import UIKit

extension HomeView {
    func startEngine(
        removesJailbreak: Bool,
        autorunConfiguration: AutorunConfiguration? = nil
    ) {
        ColdLaunchAutorun.shared.cancel()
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
                bootLogoUsesDarkAppearance: bootLogoUsesDarkAppearance,
                autorunConfiguration: autorunConfiguration
            )
        } catch {
            let message = if let confirmationError = error as? JailbreakTarget.ConfirmationError {
                confirmationError.localizedDescription(in: runtime.resourceBundle)
            } else {
                error.localizedDescription
            }
            AppLog.error(Self.self, "target confirmation failed: \(message)")
            alert = Presentation.Alert(
                title: String(
                    localized: "Unsupported Target",
                    bundle: runtime.resourceBundle
                ),
                message: message
            )
            return
        }

        AppLog.info(Self.self, "target confirmed \(target.logDescription)")
        if #available(iOS 17.0, *) {
            withAnimation(.spring(duration: 0.5, bounce: 0, blendDuration: 0.25)) {
                screen = .engine
            }
        } else {
            withAnimation(.spring(response: 0.5, dampingFraction: 1, blendDuration: 0.25)) {
                screen = .engine
            }
        }
        // Starting work must not depend on SwiftUI rendering or completing the transition.
        engineSession.start(
            manifest: manifest,
            onSuccess: {
                guard removesJailbreak else { return }
                alert = .jailbreakRemovalComplete(in: runtime.resourceBundle)
            }
        )
    }

    func restartDeviceAfterRemoval() {
        Task {
            do {
                try await engineSession.restartDevice()
            } catch {
                AppLog.error(Self.self, "device restart failed: \(error.localizedDescription)")
                alert = Presentation.Alert(
                    title: String(
                        localized: "Restart Device failed.",
                        bundle: runtime.resourceBundle
                    ),
                    message: error.localizedDescription,
                    kind: .suspendsApplication
                )
            }
        }
    }

    func suspendApplication() {
        UIApplication.shared.perform(NSSelectorFromString("suspend"))
    }
}
