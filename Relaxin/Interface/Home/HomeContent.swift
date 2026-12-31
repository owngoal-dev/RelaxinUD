//
//  HomeContent.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

/// What the home screen shows at one moment. A view controller makes it from its state.
struct HomeContent<Action: Hashable> {
    let terminalText: NSAttributedString
    var rendersTerminalBackgroundActively = false
    let showsMenu: Bool
    let menu: OptionListContent<Action>
    let isVolumeButtonInputEnabled: Bool
}
