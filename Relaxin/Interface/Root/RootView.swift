//
//  RootView.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import SwiftUI
import UIKit

struct RootView: View {
    let runtime: RelaxinRuntime

    var body: some View {
        NavigationStack {
            HomeView(runtime: runtime)
                .toolbar(.hidden, for: .navigationBar)
        }
        .font(Theme.font)
        .dynamicTypeSize(.medium)
        .tint(Theme.accent)
        .frame(minWidth: minSize?.width, minHeight: minSize?.height)
    }

    /// Prevents resizable iPad windows from clipping the terminal column.
    private var minSize: CGSize? {
        UIDevice.current.userInterfaceIdiom == .pad
            ? CGSize(width: 560, height: 760)
            : nil
    }
}

#Preview {
    RootView(runtime: .native)
}
