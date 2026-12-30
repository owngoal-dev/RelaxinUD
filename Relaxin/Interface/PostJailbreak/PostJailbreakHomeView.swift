//
//  PostJailbreakHomeView.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import LocalAuthentication
import SwiftUI

struct PostJailbreakHomeView: View {
    private static let ownGoalStudioPicksURL = URL(string: "https://owngoal.dev")!

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.openURL) private var openURL
    @ObservedObject var session: PostJailbreakSession

    let environment: PostJailbreakEnvironment

    @State private var screen = Screen.home
    @State private var alert: Alert?
    @State private var visibleCreditCharacterCount = 0
    @State private var terminalColumnCount = 32

    private var bootLogoUsesDarkAppearance: Bool {
        colorScheme == .dark
    }

    private var isAlertPresented: Binding<Bool> {
        Binding(
            get: { alert != nil },
            set: { isPresented in
                if !isPresented {
                    alert = nil
                }
            }
        )
    }

    private var terminalOutput: [TerminalOutputLine] {
        guard session.isPerformingAction,
              screen == .confirmation(.removeJailbreak)
        else {
            return session.output
        }
        return session.output + [
            TerminalOutputLine(
                label: String(
                    localized: "Removing the jailbreak. Keep Relaxin in the foreground.",
                    bundle: environment.resourceBundle
                ),
                status: .running
            ),
        ]
    }

    private var terminalText: String {
        switch screen.terminalSurface {
        case .home:
            RelaxinTerminalContent.home(
                isJailbroken: true,
                resourceBundle: environment.resourceBundle
            )
        case let .command(command):
            RelaxinTerminalContent.command(
                command: command,
                output: terminalOutput,
                isJailbroken: true,
                terminalWidth: terminalColumnCount,
                resourceBundle: environment.resourceBundle
            )
        case .credits:
            RelaxinTerminalContent.credits(
                visibleCharacterCount: visibleCreditCharacterCount
            )
        }
    }

    private var terminalAccessibleLinks: [TerminalPresenter.AccessibleLink] {
        guard screen == .credits else { return [] }
        return RelaxinCredits.accessibleLinks
    }

    private var menuItems: [OptionListItem<MenuAction>] {
        guard session.isAvailable else { return [] }
        return screen.menuEntries(
            runtimeOptions: session.runtimeOptions,
            resourceBundle: environment.resourceBundle
        ).map { entry in
            OptionListItem(id: entry.action, title: entry.title)
        }
    }

    private var menuShareItems: [MenuAction: URL] {
        guard screen == .credits,
              let url = environment.resourceBundle.url(
                  forResource: "Licenses",
                  withExtension: "txt"
              )
        else {
            return [:]
        }
        return [.showSoftwareLicense: url]
    }

    private var enabledToggleOptions: Set<ToggleOption> {
        Set(
            ToggleOption.allCases.filter {
                $0.isEnabled(in: session.runtimeOptions)
            }
        )
    }

    private var homeContentView: some View {
        HomeContent(
            terminalText: terminalText,
            terminalAccessibleLinks: terminalAccessibleLinks,
            terminalHeight: screen.terminalHeight,
            rendersTerminalBackgroundActively: false,
            showsMenu: session.isAvailable,
            menuItems: menuItems,
            preferredMenuAction: nil,
            secondaryMenuActions: [.back],
            shareItems: menuShareItems,
            loadingMenuActions: [],
            isVolumeButtonInputEnabled: alert == nil
                && !session.isPerformingAction,
            onTerminalColumnCountChange: { terminalColumnCount = $0 },
            onSelectMenuItem: performMenuAction
        )
    }

    var body: some View {
        homeContentView
            .disabled(session.isPerformingAction)
            .allowsHitTesting(!session.isPerformingAction)
            .task(id: screen == .credits) {
                await animateCreditsIfNeeded()
            }
            .task(id: session.hasBaseBinVersionMismatch) {
                guard session.hasBaseBinVersionMismatch else { return }
                alert = .relaxinUpdateRequiresReboot(
                    in: environment.resourceBundle
                )
            }
            .modifier(
                LightImpactFeedbackModifier(trigger: screen) { oldScreen, newScreen in
                    oldScreen != newScreen
                }
            )
            .modifier(LightImpactFeedbackModifier(trigger: enabledToggleOptions))
            .alert(
                alert?.title ?? "",
                isPresented: isAlertPresented,
                presenting: alert,
                actions: alertActions,
                message: { alert in
                    Text(alert.message)
                }
            )
    }

    private func performMenuAction(_ action: MenuAction) {
        switch action {
        case .advancedOptions:
            session.refreshRuntimeOptions()
            screen = .advancedOptions
        case .resetAndRemoval:
            screen = .resetAndRemoval
        case .reinstallPackageManagers:
            screen = .reinstallPackageManagers
        case .credits:
            screen = .credits
        case .openOwnGoalStudioPicks:
            openURL(Self.ownGoalStudioPicksURL)
        case .showSoftwareLicense:
            showSoftwareLicenseUnavailable()
        case .joinDiscord:
            openURL(RelaxinCredits.discordURL)
        case let .toggleOption(option):
            toggle(option)
        case let .confirm(action):
            screen = .confirmation(action)
        case .restartSpringBoard:
            session.perform(.restartSpringBoard)
        case .restartUserspace:
            restartUserspace()
        case .refreshJailbreakApps:
            session.perform(.refreshJailbreakApps)
        case .resetMobilePassword:
            authenticateForPasswordReset()
        case .reinstallIrisin:
            session.reinstallIrisin()
        case .removeJailbreak:
            session.perform(.removeJailbreak)
        case .back:
            if let destination = screen.backDestination {
                screen = destination
            }
        }
    }

    private func toggle(_ option: ToggleOption) {
        let enabled = !option.isEnabled(in: session.runtimeOptions)
        switch option {
        case .tweakInjection:
            session.setTweakInjectionEnabled(enabled)
            alert = .userspaceRebootRequired(in: environment.resourceBundle)
        case .appJIT:
            session.setAppJITEnabled(enabled)
        case .idownload:
            session.setIDownloadEnabled(enabled)
        }
    }

    private func restartUserspace() {
        session.perform(
            .restartUserspace(darkAppearance: bootLogoUsesDarkAppearance)
        )
    }

    @ViewBuilder
    private func alertActions(for alert: Alert) -> some View {
        switch alert.kind {
        case .notice:
            Button(
                String(
                    localized: "OK",
                    bundle: environment.resourceBundle
                )
            ) {}
        case .userspaceRebootRequired:
            Button(
                String(
                    localized: "Reboot Now",
                    bundle: environment.resourceBundle
                )
            ) {
                restartUserspace()
            }
            Button(
                String(
                    localized: "Reboot Later",
                    bundle: environment.resourceBundle
                ),
                role: .cancel
            ) {}
        case .relaxinUpdateRequiresReboot:
            Button(
                String(
                    localized: "Restart Device",
                    bundle: environment.resourceBundle
                )
            ) {
                session.perform(.restartDevice)
            }
            #if DEBUG
                Button(
                    String(
                        localized: "Restart Userspace",
                        bundle: environment.resourceBundle
                    )
                ) {
                    session.perform(.updateBaseBin)
                }
            #endif
        }
    }

    private func authenticateForPasswordReset() {
        let context = LAContext()
        var authenticationError: NSError?
        guard context.canEvaluatePolicy(
            .deviceOwnerAuthentication,
            error: &authenticationError
        ) else {
            session.perform(.resetMobilePassword)
            return
        }

        context.evaluatePolicy(
            .deviceOwnerAuthentication,
            localizedReason: String(
                localized: "Authentication is required to change your mobile password.",
                bundle: environment.resourceBundle
            )
        ) { success, _ in
            guard success else { return }
            Task { @MainActor in
                session.perform(.resetMobilePassword)
            }
        }
    }

    private func showSoftwareLicenseUnavailable() {
        let message = String(
            localized: "The software license file is missing.",
            bundle: environment.resourceBundle
        )
        AppLog.error(Self.self, message)
        alert = Alert(
            title: String(
                localized: "Software License Unavailable",
                bundle: environment.resourceBundle
            ),
            message: message
        )
    }

    private func animateCreditsIfNeeded() async {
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
