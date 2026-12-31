//
//  HomeViewController.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Combine
import UIKit

final class HomeViewController: UIViewController {
    let runtime: RelaxinRuntime
    let engineSession: EngineSession

    var screen = Screen.home {
        didSet {
            guard screen != oldValue else { return }
            if screen == .credits {
                creditsReveal.start()
            } else {
                creditsReveal.stop()
            }
            if screen.showsMenu {
                LightImpactFeedback.play()
            }
            setNeedsContentUpdate()
        }
    }

    var configuration: JailbreakConfiguration {
        didSet {
            if ToggleOption.allCases.contains(where: {
                $0.isEnabled(in: configuration) != $0.isEnabled(in: oldValue)
            }) {
                LightImpactFeedback.play()
            }
            setNeedsContentUpdate()
        }
    }

    var logExportState = LogExportState.idle {
        didSet { setNeedsContentUpdate() }
    }

    private(set) lazy var modalPresenter = ModalPresenter(host: self) { [weak self] in
        self?.setNeedsContentUpdate()
    }

    private lazy var creditsReveal = CreditsReveal { [weak self] in
        self?.setNeedsContentUpdate()
    }

    private let contentView = HomeContentView<MenuAction>()
    private var failureView: FailureView?
    private var postJailbreakViewController: PostJailbreakHomeViewController?
    private var needsContentUpdate = true
    private var hasAppeared = false
    private var subscriptions: Set<AnyCancellable> = []

    init(runtime: RelaxinRuntime) {
        self.runtime = runtime
        engineSession = EngineSession(runtime: runtime)
        configuration = JailbreakConfiguration(defaults: runtime.defaults)
        super.init(nibName: nil, bundle: nil)
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    var bootLogoUsesDarkAppearance: Bool {
        traitCollection.userInterfaceStyle == .dark
    }

    override var preferredStatusBarStyle: UIStatusBarStyle {
        failureView == nil ? .default : .lightContent
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = Theme.background

        contentView.onSelectMenuItem = { [weak self] in
            self?.performMenuAction($0)
        }
        contentView.onShareMenuItem = { [weak self] in
            self?.modalPresenter.presentShareSheet(for: $0, from: $1)
        }
        #if DEBUG
            contentView.terminalView.addGestureRecognizer(
                UILongPressGestureRecognizer(target: self, action: #selector(debugLongPress(_:)))
            )
        #endif
        observeState()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        if !hasAppeared {
            hasAppeared = true
            engineSession.postJailbreakSession.refreshAvailability()
        }
        modalPresenter.presentWaitingAlert()
    }

    override func viewWillLayoutSubviews() {
        super.viewWillLayoutSubviews()
        guard needsContentUpdate else { return }
        needsContentUpdate = false
        updateContent()
    }

    /// Changes of one turn of the run loop end up in a single update, before the next frame.
    func setNeedsContentUpdate() {
        needsContentUpdate = true
        viewIfLoaded?.setNeedsLayout()
    }

    #if DEBUG
        @objc private func debugLongPress(_ gestureRecognizer: UILongPressGestureRecognizer) {
            guard gestureRecognizer.state == .began else { return }
            engineSession.postJailbreakSession.debugSetAvailable(true)
        }
    #endif

    private func observeState() {
        engineSession.objectWillChange
            .sink { [weak self] in self?.setNeedsContentUpdate() }
            .store(in: &subscriptions)
        // Only the start of a jailbreak changes the screen. After a removal, its output stays.
        engineSession.postJailbreakSession.$isAvailable
            .removeDuplicates()
            .dropFirst()
            .filter(\.self)
            .sink { [weak self] _ in
                #if DEBUG
                    LightImpactFeedback.play()
                #endif
                self?.setNeedsContentUpdate()
            }
            .store(in: &subscriptions)
        // The value is committed only after the publisher has sent it.
        HomeScreenShortcut.shared.$jailbreakRequested
            .receive(on: DispatchQueue.main)
            .filter(\.self)
            .sink { [weak self] _ in self?.handleHomeScreenShortcut() }
            .store(in: &subscriptions)
        NotificationCenter.default
            .publisher(for: UIApplication.didBecomeActiveNotification)
            .sink { [weak self] _ in self?.handleHomeScreenShortcut() }
            .store(in: &subscriptions)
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
        modalPresenter.dismiss()
        startEngine(removesJailbreak: false)
    }
}

// MARK: - Content

private extension HomeViewController {
    var terminalText: NSAttributedString {
        switch screen.terminalSurface {
        case .home:
            RelaxinTerminalContent.home(
                isJailbroken: false,
                resourceBundle: runtime.resourceBundle
            )
        case let .command(command):
            RelaxinTerminalContent.command(
                command: command,
                output: engineSession.output,
                isJailbroken: false,
                resourceBundle: runtime.resourceBundle
            )
        case .credits:
            RelaxinCredits.terminalText(
                visibleCharacterCount: creditsReveal.visibleCharacterCount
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
                    resourceBundle: runtime.resourceBundle
                )
            }
        }
    }

    func updateContent() {
        if case let .failed(failure) = engineSession.phase {
            showFailure(failure)
        } else if engineSession.postJailbreakSession.isAvailable {
            showPostJailbreak()
        } else {
            showHome()
        }
    }

    func showHome() {
        contentView.apply(
            HomeContent(
                terminalText: terminalText,
                rendersTerminalBackgroundActively: screen == .engine,
                showsMenu: screen.showsMenu,
                menu: OptionListContent(
                    entries: menuItems,
                    preferredSelection: preferredMenuAction,
                    secondaryActions: [.back],
                    shareItems: menuShareItems,
                    loadingActions: loadingMenuActions
                ),
                isVolumeButtonInputEnabled: !modalPresenter.isActive
            )
        )
        showBody(contentView)
    }

    func showFailure(_ failure: EngineSession.Failure) {
        // A failed engine does not run again, so the report stays until the app quits.
        let failureView = failureView ?? FailureView(
            failure: failure,
            resourceBundle: runtime.resourceBundle
        )
        self.failureView = failureView
        showBody(failureView)
        setNeedsStatusBarAppearanceUpdate()
    }

    func showPostJailbreak() {
        guard postJailbreakViewController == nil else { return }
        let viewController = PostJailbreakHomeViewController(
            session: engineSession.postJailbreakSession
        )
        postJailbreakViewController = viewController
        modalPresenter.dismiss()
        addChild(viewController)
        showBody(viewController.view)
        viewController.didMove(toParent: self)
    }

    /// Only one of the screens is in the window: a hidden list would still listen to the volume buttons.
    func showBody(_ body: UIView) {
        guard body.superview !== view else { return }
        if let postJailbreakViewController, postJailbreakViewController.view !== body {
            postJailbreakViewController.willMove(toParent: nil)
            postJailbreakViewController.view.removeFromSuperview()
            postJailbreakViewController.removeFromParent()
            self.postJailbreakViewController = nil
        }
        for subview in view.subviews {
            subview.removeFromSuperview()
        }
        UIView.performWithoutAnimation {
            body.frame = view.bounds
            body.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            view.addSubview(body)
            body.layoutIfNeeded()
        }
    }
}
