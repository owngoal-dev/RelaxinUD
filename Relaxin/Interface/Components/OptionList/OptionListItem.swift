//
//  OptionListItem.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

struct OptionListItem<Action: Hashable>: Identifiable {
    let id: Action
    let title: String
}
