//
//  LightImpactFeedback.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

@MainActor
enum LightImpactFeedback {
    static func play() {
        UIImpactFeedbackGenerator(style: .light).impactOccurred()
    }
}
