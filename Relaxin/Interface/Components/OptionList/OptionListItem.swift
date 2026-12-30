//
//  OptionListItem.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

struct OptionListItem<Action: Hashable>: Identifiable {
    let id: Action
    let title: String
}
