//
//  CreditsReveal.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

/// Types the credits out while they are on screen.
@MainActor
final class CreditsReveal {
    private(set) var visibleCharacterCount = 0
    private let onChange: () -> Void
    private var task: Task<Void, Never>?

    init(onChange: @escaping () -> Void) {
        self.onChange = onChange
    }

    func start() {
        stop()
        task = Task { [weak self] in
            await RelaxinCredits.reveal { count in
                self?.visibleCharacterCount = count
                self?.onChange()
            }
        }
    }

    func stop() {
        task?.cancel()
        task = nil
        visibleCharacterCount = 0
    }
}
