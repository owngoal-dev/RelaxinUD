//
//  LightImpactFeedbackModifier.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import SwiftUI
import UIKit

struct LightImpactFeedbackModifier<Trigger: Equatable>: ViewModifier {
    let trigger: Trigger
    var shouldPlay: (Trigger) -> Bool = { _ in true }

    func body(content: Content) -> some View {
        if #available(iOS 17.0, *) {
            content.sensoryFeedback(
                .impact(weight: .light),
                trigger: trigger,
                condition: { _, newTrigger in shouldPlay(newTrigger) }
            )
        } else {
            content.onChange(of: trigger) { newTrigger in
                guard shouldPlay(newTrigger) else { return }
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
            }
        }
    }
}
