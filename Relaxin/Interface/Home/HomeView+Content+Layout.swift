//
//  HomeView+Content+Layout.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import CoreGraphics

enum HomeContentLayout {
    static let minimumTopSpacing: CGFloat = 16
    static let terminalHeight: CGFloat = 340
    static let creditsTerminalHeight: CGFloat = terminalHeight
    static let minimumMenuViewportHeight: CGFloat = 150
    static let minimumBottomSpacing: CGFloat = 48

    static var minimumMenuLayoutHeight: CGFloat {
        minimumTopSpacing
            + terminalHeight
            + minimumMenuViewportHeight
            + minimumBottomSpacing
    }
}
