//
//  IdleTimerLease.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

/// Keeps the screen awake until every app-owned lease has ended.
@MainActor
final class IdleTimerLease {
    private static var activeCount = 0
    private static var wasIdleTimerDisabled = false
    private var isActive = true

    init() {
        if Self.activeCount == 0 {
            Self.wasIdleTimerDisabled = UIApplication.shared.isIdleTimerDisabled
            UIApplication.shared.isIdleTimerDisabled = true
        }
        Self.activeCount += 1
    }

    func end() {
        guard isActive else { return }
        isActive = false
        Self.activeCount -= 1
        if Self.activeCount == 0 {
            UIApplication.shared.isIdleTimerDisabled = Self.wasIdleTimerDisabled
        }
    }
}
