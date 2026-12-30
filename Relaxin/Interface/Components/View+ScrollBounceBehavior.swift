//
//  View+ScrollBounceBehavior.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import SwiftUI

extension View {
    @ViewBuilder
    func basedOnSizeScrollBounceBehavior() -> some View {
        if #available(iOS 16.4, *) {
            scrollBounceBehavior(.basedOnSize)
        } else {
            self
        }
    }
}
