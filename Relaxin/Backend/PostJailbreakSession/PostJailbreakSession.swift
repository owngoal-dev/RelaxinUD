//
//  PostJailbreakSession.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Combine
import Foundation
import RelaxinPostJailbreak

@MainActor
final class PostJailbreakSession: ObservableObject {
    typealias ReinstallIrisinAction = @MainActor (
        _ output: @escaping (String) -> Void
    ) async throws -> Void

    @Published private(set) var isAvailable = false
    @Published private(set) var runtimeOptions = RuntimeOptions()
    @Published private(set) var output: [TerminalOutputLine] = []
    @Published private(set) var isPerformingAction = false
    @Published private(set) var hasBaseBinVersionMismatch = false

    let environment: PostJailbreakEnvironment
    private let controller: RLXPostJailbreakController
    private let reinstallIrisinAction: ReinstallIrisinAction
    #if DEBUG
        private var debugAvailableOverride: Bool?
    #endif

    init(
        environment: PostJailbreakEnvironment,
        controller: RLXPostJailbreakController,
        reinstallIrisin: @escaping ReinstallIrisinAction
    ) {
        self.environment = environment
        self.controller = controller
        reinstallIrisinAction = reinstallIrisin
        isAvailable = controller.hasActiveRootHideRuntime()
    }

    func refreshAvailability() {
        #if DEBUG
            if let debugAvailableOverride {
                isAvailable = debugAvailableOverride
                return
            }
        #endif
        isAvailable = controller.isAvailable()
        hasBaseBinVersionMismatch = isAvailable
            && !controller.installedBaseBinMatchesBundledVersion()
        if isAvailable {
            refreshRuntimeOptions()
        }
    }

    func refreshRuntimeOptions() {
        guard isAvailable else { return }
        runtimeOptions = RuntimeOptions(
            tweakInjectionEnabled: controller.tweakInjectionEnabled(),
            appJITEnabled: controller.appJITEnabled(),
            iDownloadEnabled: controller.iDownloadEnabled()
        )
    }

    func setTweakInjectionEnabled(_ enabled: Bool) {
        guard isAvailable else { return }
        controller.setTweakInjectionEnabled(enabled)
        runtimeOptions.tweakInjectionEnabled = enabled
    }

    func setAppJITEnabled(_ enabled: Bool) {
        guard isAvailable else { return }
        controller.setAppJITEnabled(enabled)
        runtimeOptions.appJITEnabled = enabled
    }

    func setIDownloadEnabled(_ enabled: Bool) {
        guard isAvailable else { return }
        IDownloadPreference.setEnabled(enabled, in: environment.jailbreakConfigurationDefaults)
        controller.setIDownloadEnabled(enabled)
        runtimeOptions.iDownloadEnabled = controller.iDownloadEnabled()
    }

    func perform(_ action: Action) {
        guard isAvailable, !isPerformingAction else { return }
        performOperation { [controller] outputHandler in
            try await controller.perform(
                action: action.postJailbreakAction,
                arguments: action.postJailbreakArguments,
                output: outputHandler
            )
        }
    }

    func reinstallIrisin() {
        performOperation(reinstallIrisinAction)
    }

    private func performOperation(
        _ operation: @escaping @MainActor (_ output: @escaping (String) -> Void) async throws -> Void
    ) {
        guard isAvailable, !isPerformingAction else { return }
        isPerformingAction = true
        Task { [self] in
            defer { isPerformingAction = false }
            do {
                let outputHandler: (String) -> Void = { message in
                    if Thread.isMainThread {
                        self.append(
                            TerminalOutputLine(label: message, status: .info)
                        )
                    } else {
                        DispatchQueue.main.sync {
                            self.append(
                                TerminalOutputLine(label: message, status: .info)
                            )
                        }
                    }
                }
                try await operation(outputHandler)
                refreshAvailability()
            } catch {
                append(
                    TerminalOutputLine(
                        label: error.localizedDescription,
                        status: .failed
                    )
                )
            }
        }
    }

    private func append(_ line: TerminalOutputLine) {
        output.append(line)
    }

    #if DEBUG
        func debugSetAvailable(_ value: Bool) {
            debugAvailableOverride = value
            isAvailable = value
            AppLog.info(Self.self, "debug post-jailbreak available=\(value ? 1 : 0)")
        }
    #endif
}

extension PostJailbreakSession {
    enum Action {
        case restartSpringBoard
        case restartUserspace(darkAppearance: Bool)
        case refreshJailbreakApps
        case resetMobilePassword
        case removeJailbreak
        case restartDevice
        case updateBaseBin
    }

    struct RuntimeOptions: Equatable {
        var tweakInjectionEnabled = true
        var appJITEnabled = false
        var iDownloadEnabled = false
    }
}

private extension PostJailbreakSession.Action {
    var postJailbreakAction: RLXPostJailbreakAction {
        switch self {
        case .restartSpringBoard:
            .restartSpringBoard
        case .restartUserspace:
            .restartUserspace
        case .refreshJailbreakApps:
            .refreshJailbreakApps
        case .resetMobilePassword:
            .resetMobilePassword
        case .removeJailbreak:
            .removeJailbreak
        case .restartDevice:
            .restartDevice
        case .updateBaseBin:
            .updateBaseBin
        }
    }

    var postJailbreakArguments: [RLXPostJailbreakActionArgumentKey: String]? {
        guard case let .restartUserspace(darkAppearance) = self else {
            return nil
        }
        return [
            .bootLogoDarkAppearanceKey: darkAppearance ? "true" : "false",
        ]
    }
}
