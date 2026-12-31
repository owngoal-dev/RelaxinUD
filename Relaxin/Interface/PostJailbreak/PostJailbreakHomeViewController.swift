//
//  PostJailbreakHomeViewController.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Combine
import UIKit

final class PostJailbreakHomeViewController: UIViewController {
    private let session: PostJailbreakSession

    private var screen = Screen.home {
        didSet {
            guard screen != oldValue else { return }
            if screen == .credits {
                creditsReveal.start()
            } else {
                creditsReveal.stop()
            }
            LightImpactFeedback.play()
            setNeedsContentUpdate()
        }
    }

    private lazy var modalPresenter = ModalPresenter(host: self) { [weak self] in
        self?.setNeedsContentUpdate()
    }

    private lazy var creditsReveal = CreditsReveal { [weak self] in
        self?.setNeedsContentUpdate()
    }

    private let contentView = HomeContentView<MenuAction>()
    private var needsContentUpdate = true
    private var subscriptions: Set<AnyCancellable> = []

    private var resourceBundle: Bundle {
        session.environment.resourceBundle
    }

    init(session: PostJailbreakSession) {
        self.session = session
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func loadView() {
        view = contentView
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        contentView.onSelectMenuItem = { [weak self] in
            self?.performMenuAction($0)
        }
        contentView.onShareMenuItem = { [weak self] in
            self?.modalPresenter.presentShareSheet(for: $0, from: $1)
        }
        observeSession()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        modalPresenter.presentWaitingAlert()
    }

    override func viewWillLayoutSubviews() {
        super.viewWillLayoutSubviews()
        guard needsContentUpdate else { return }
        needsContentUpdate = false
        updateContent()
    }

    /// Changes of one turn of the run loop end up in a single update, before the next frame.
    private func setNeedsContentUpdate() {
        needsContentUpdate = true
        viewIfLoaded?.setNeedsLayout()
    }

    private func observeSession() {
        session.objectWillChange
            .sink { [weak self] in self?.setNeedsContentUpdate() }
            .store(in: &subscriptions)
        session.$runtimeOptions
            .map { options in ToggleOption.allCases.filter { $0.isEnabled(in: options) } }
            .removeDuplicates()
            .dropFirst()
            .sink { _ in LightImpactFeedback.play() }
            .store(in: &subscriptions)
        session.$hasBaseBinVersionMismatch
            .removeDuplicates()
            .filter(\.self)
            .sink { [weak self] _ in
                guard let self else { return }
                present(.relaxinUpdateRequiresReboot(in: resourceBundle))
            }
            .store(in: &subscriptions)
    }
}

// MARK: - Content

private extension PostJailbreakHomeViewController {
    var terminalOutput: [TerminalOutputLine] {
        guard session.isPerformingAction,
              screen == .confirmation(.removeJailbreak)
        else {
            return session.output
        }
        return session.output + [
            TerminalOutputLine(
                label: String(
                    localized: "Removing the jailbreak. Keep Relaxin in the foreground.",
                    bundle: resourceBundle
                ),
                status: .running
            ),
        ]
    }

    var terminalText: NSAttributedString {
        switch screen.terminalSurface {
        case .home:
            RelaxinTerminalContent.home(
                isJailbroken: true,
                resourceBundle: resourceBundle
            )
        case let .command(command):
            RelaxinTerminalContent.command(
                command: command,
                output: terminalOutput,
                isJailbroken: true,
                resourceBundle: resourceBundle
            )
        case .credits:
            RelaxinCredits.terminalText(
                visibleCharacterCount: creditsReveal.visibleCharacterCount
            )
        }
    }

    var menuItems: [OptionListItem<MenuAction>] {
        screen.menuEntries(
            runtimeOptions: session.runtimeOptions,
            resourceBundle: resourceBundle
        ).map { entry in
            OptionListItem(id: entry.action, title: entry.title)
        }
    }

    var menuShareItems: [MenuAction: URL] {
        guard screen == .credits,
              let url = RelaxinCredits.softwareLicenseURL(in: resourceBundle)
        else {
            return [:]
        }
        return [.showSoftwareLicense: url]
    }

    func updateContent() {
        contentView.apply(
            HomeContent(
                terminalText: terminalText,
                showsMenu: session.isAvailable,
                menu: OptionListContent(
                    entries: menuItems,
                    secondaryActions: [.back],
                    shareItems: menuShareItems,
                    isEnabled: !session.isPerformingAction
                ),
                isVolumeButtonInputEnabled: !modalPresenter.isActive
                    && !session.isPerformingAction
            )
        )
    }
}

// MARK: - Actions

private extension PostJailbreakHomeViewController {
    func performMenuAction(_ action: MenuAction) {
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
            UIApplication.shared.open(RelaxinCredits.ownGoalStudioPicksURL)
        case .showSoftwareLicense:
            showSoftwareLicenseUnavailable()
        case .joinDiscord:
            UIApplication.shared.open(RelaxinCredits.discordURL)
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

    func toggle(_ option: ToggleOption) {
        let enabled = !option.isEnabled(in: session.runtimeOptions)
        switch option {
        case .tweakInjection:
            session.setTweakInjectionEnabled(enabled)
            present(.userspaceRebootRequired(in: resourceBundle))
        case .appJIT:
            session.setAppJITEnabled(enabled)
        case .idownload:
            session.setIDownloadEnabled(enabled)
        }
    }

    func restartUserspace() {
        session.perform(
            .restartUserspace(darkAppearance: traitCollection.userInterfaceStyle == .dark)
        )
    }

    func showSoftwareLicenseUnavailable() {
        let text = RelaxinCredits.softwareLicenseUnavailable(in: resourceBundle)
        AppLog.error(Self.self, text.message)
        present(Alert(title: text.title, message: text.message))
    }

    func present(_ alert: Alert) {
        modalPresenter.presentAlert(
            title: alert.title,
            message: alert.message,
            actions: actions(for: alert.kind)
        )
    }

    func actions(for kind: Alert.Kind) -> [AlertAction] {
        switch kind {
        case .notice:
            return [AlertAction(title: String(localized: "OK", bundle: resourceBundle))]
        case .userspaceRebootRequired:
            return [
                AlertAction(
                    title: String(localized: "Reboot Later", bundle: resourceBundle),
                    style: .cancel
                ),
                AlertAction(
                    title: String(localized: "Reboot Now", bundle: resourceBundle),
                    isPreferred: true
                ) { [weak self] in
                    self?.restartUserspace()
                },
            ]
        case .relaxinUpdateRequiresReboot:
            var actions = [
                AlertAction(
                    title: String(localized: "Restart Device", bundle: resourceBundle),
                    isPreferred: true
                ) { [weak self] in
                    self?.session.perform(.restartDevice)
                },
            ]
            #if DEBUG
                actions.append(
                    AlertAction(
                        title: String(localized: "Restart Userspace", bundle: resourceBundle)
                    ) { [weak self] in
                        self?.session.perform(.updateBaseBin)
                    }
                )
            #endif
            return actions
        }
    }
}
