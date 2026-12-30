//
//  HomeView.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation
import SwiftUI

struct HomeView: View {
    let runtime: RelaxinRuntime

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.openURL) var openURL
    @StateObject var engineSession: EngineSession
    @ObservedObject private var coldLaunchAutorun = ColdLaunchAutorun.shared
    @State var screen = Screen.home
    @State var configuration: JailbreakConfiguration
    @State var alert: Presentation.Alert?
    @State var logExportState = LogExportState.idle
    @State private var visibleCreditCharacterCount = 0
    @State private var terminalColumnCount = 32

    init(runtime: RelaxinRuntime) {
        self.runtime = runtime
        _engineSession = StateObject(wrappedValue: EngineSession(runtime: runtime))
        _configuration = State(
            initialValue: JailbreakConfiguration(defaults: runtime.defaults)
        )
    }

    var bootLogoUsesDarkAppearance: Bool {
        colorScheme == .dark
    }

    private var enabledToggleOptions: Set<ToggleOption> {
        Set(
            ToggleOption.allCases.filter {
                $0.isEnabled(in: configuration)
            }
        )
    }

    private var terminalText: String {
        switch screen.terminalSurface {
        case .home:
            RelaxinTerminalContent.home(
                isJailbroken: false,
                autorunSecondsRemaining: coldLaunchAutorun.secondsRemaining,
                resourceBundle: runtime.resourceBundle
            )
        case let .command(command):
            RelaxinTerminalContent.command(
                command: command,
                output: engineSession.output,
                isJailbroken: false,
                terminalWidth: terminalColumnCount,
                resourceBundle: runtime.resourceBundle
            )
        case .credits:
            RelaxinTerminalContent.credits(
                visibleCharacterCount: visibleCreditCharacterCount
            )
        case .engine:
            if case .idle = engineSession.phase {
                RelaxinTerminalContent.home(
                    isJailbroken: false,
                    resourceBundle: runtime.resourceBundle
                )
            } else {
                RelaxinTerminalContent.running(
                    output: engineSession.output,
                    isJailbroken: false,
                    terminalWidth: terminalColumnCount,
                    resourceBundle: runtime.resourceBundle
                )
            }
        }
    }

    private var terminalAccessibleLinks: [TerminalPresenter.AccessibleLink] {
        guard screen == .credits else { return [] }
        return RelaxinCredits.accessibleLinks
    }

    private var rendersTerminalBackgroundActively: Bool {
        screen == .engine && !isShowingFailure
    }

    private var engineFailure: EngineSession.Failure? {
        guard case let .failed(failure) = engineSession.phase else { return nil }
        return failure
    }

    private var isShowingFailure: Bool {
        engineFailure != nil
    }

    private var primaryContent: some View {
        HomeContent(
            terminalText: terminalText,
            terminalAccessibleLinks: terminalAccessibleLinks,
            terminalHeight: screen.terminalHeight,
            rendersTerminalBackgroundActively: rendersTerminalBackgroundActively,
            showsMenu: screen.showsMenu,
            menuItems: menuItems,
            preferredMenuAction: preferredMenuAction,
            secondaryMenuActions: [.back],
            shareItems: menuShareItems,
            loadingMenuActions: loadingMenuActions,
            isVolumeButtonInputEnabled: alert == nil,
            onTerminalColumnCountChange: { terminalColumnCount = $0 },
            onSelectMenuItem: performMenuAction,
            onTerminalLongPress: {
                #if DEBUG
                    engineSession.postJailbreakSession.debugSetAvailable(true)
                #endif
            }
        )
    }

    @ViewBuilder private var presentedContent: some View {
        if #available(iOS 17.0, *) {
            if let failure = engineFailure {
                FailureView(
                    failure: failure,
                    resourceBundle: runtime.resourceBundle
                )
            } else {
                primaryContent
            }
        } else {
            ZStack {
                primaryContent
                    .allowsHitTesting(!isShowingFailure)
                    .accessibilityHidden(isShowingFailure)

                if let failure = engineFailure {
                    FailureView(
                        failure: failure,
                        resourceBundle: runtime.resourceBundle
                    )
                    .zIndex(1)
                }
            }
        }
    }

    @ViewBuilder private var productContent: some View {
        if engineSession.postJailbreakSession.isAvailable,
           !isShowingFailure
        {
            PostJailbreakHomeView(
                session: engineSession.postJailbreakSession,
                environment: runtime.postJailbreakEnvironment
            )
        } else {
            presentedContent
                .alert(
                    alert?.title ?? "",
                    isPresented: Binding(
                        get: { alert != nil },
                        set: {
                            if !$0 {
                                alert = nil
                            }
                        }
                    ),
                    presenting: alert
                ) { alert in
                    switch alert.kind {
                    case .notice:
                        Button(
                            String(
                                localized: "OK",
                                bundle: runtime.resourceBundle
                            )
                        ) {}
                    case .suspendsApplication:
                        Button(
                            String(
                                localized: "OK",
                                bundle: runtime.resourceBundle
                            )
                        ) {
                            suspendApplication()
                        }
                    }
                } message: { alert in
                    Text(alert.message)
                }
        }
    }

    var body: some View {
        productContent
            .background {
                if coldLaunchAutorun.monitorsInteraction {
                    ColdLaunchTouchObserver(onTouch: coldLaunchAutorun.cancel)
                        .frame(width: 0, height: 0)
                        .accessibilityHidden(true)
                }
            }
            .onReceive(NotificationCenter.default.publisher(for: HardwareButtonEventMonitor.interactionNotification)) { _ in
                coldLaunchAutorun.cancel()
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.willResignActiveNotification)) { _ in
                coldLaunchAutorun.cancel()
            }
            // onChange waits for a rendered frame. Receive the request directly,
            // after @Published has committed its new value, even during app activation.
            .onReceive(HomeScreenShortcut.shared.$jailbreakRequested.receive(on: DispatchQueue.main)) { requested in
                guard requested else { return }
                handleHomeScreenShortcut()
            }
            .onReceive(NotificationCenter.default.publisher(for: UIApplication.didBecomeActiveNotification)) { _ in
                handleHomeScreenShortcut()
                startColdLaunchAutorunIfNeeded()
            }
            .task {
                engineSession.postJailbreakSession.refreshAvailability()
                guard let action = AutorunAction.requested,
                      !engineSession.postJailbreakSession.isAvailable
                else {
                    startColdLaunchAutorunIfNeeded()
                    return
                }
                switch action {
                case .jailbreak:
                    AppLog.info(Self.self, "autorun jailbreak requested")
                    startEngine(
                        removesJailbreak: false,
                        autorunConfiguration: .defaults
                    )
                case .removeBeforeJailbreak:
                    AppLog.info(Self.self, "autorun pre-jailbreak removal requested")
                    startEngine(removesJailbreak: true)
                }
            }
            .modifier(
                LightImpactFeedbackModifier(trigger: screen) { oldScreen, newScreen in
                    oldScreen != newScreen && newScreen.showsMenu
                }
            )
            .modifier(LightImpactFeedbackModifier(trigger: enabledToggleOptions))
        #if DEBUG
            .modifier(
                LightImpactFeedbackModifier(
                    trigger: engineSession.postJailbreakSession.isAvailable
                )
            )
        #endif
            .task(id: screen == .credits) {
                visibleCreditCharacterCount = 0
                guard screen == .credits else { return }

                var characterCount = 0
                while characterCount < RelaxinCredits.characterCount {
                    do {
                        try await Task.sleep(
                            for: .milliseconds(.random(in: 15 ... 35))
                        )
                    } catch {
                        return
                    }
                    guard !Task.isCancelled else { return }
                    characterCount = min(
                        characterCount + .random(in: 1 ... 4),
                        RelaxinCredits.characterCount
                    )
                    visibleCreditCharacterCount = characterCount
                }
            }
    }

    private func handleHomeScreenShortcut() {
        guard UIApplication.shared.applicationState == .active,
              HomeScreenShortcut.shared.consumeJailbreakRequest()
        else { return }
        engineSession.postJailbreakSession.refreshAvailability()
        guard !engineSession.postJailbreakSession.isAvailable else {
            AppLog.info(Self.self, "home screen jailbreak shortcut ignored: already jailbroken")
            return
        }
        AppLog.info(Self.self, "home screen jailbreak shortcut requested")
        alert = nil
        startEngine(removesJailbreak: false)
    }

    private func startColdLaunchAutorunIfNeeded() {
        guard UIApplication.shared.applicationState == .active else { return }
        coldLaunchAutorun.startIfNeeded(
            canStart: screen == .home && alert == nil
                && !engineSession.postJailbreakSession.isAvailable
                && !HomeScreenShortcut.shared.jailbreakRequested
        ) {
            engineSession.postJailbreakSession.refreshAvailability()
            guard UIApplication.shared.applicationState == .active,
                  screen == .home, alert == nil,
                  !engineSession.postJailbreakSession.isAvailable,
                  let configuration = coldLaunchAutorun.configuration
            else { return }
            startEngine(
                removesJailbreak: false,
                autorunConfiguration: configuration
            )
        }
    }
}

#Preview {
    NavigationStack {
        HomeView(runtime: .native)
    }
}
