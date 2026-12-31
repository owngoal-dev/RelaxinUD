//
//  TerminalCharacterBackground.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import SwiftUI

struct TerminalCharacterBackground: View {
    let rendersActively: Bool

    var body: some View {
        Group {
            if rendersActively {
                ActiveTerminalCharacterBackground()
            } else {
                StaticTerminalCharacterBackground()
            }
        }
        .clipped()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

private struct ActiveTerminalCharacterBackground: View {
    var body: some View {
        TimelineView(.animation(minimumInterval: 1 / 24)) { timeline in
            let phase = timeline.date.timeIntervalSinceReferenceDate * 0.18

            Canvas(rendersAsynchronously: true) { context, size in
                drawCharacters(in: context, size: size, phase: phase)
            }
        }
    }

    private func drawCharacters(
        in context: GraphicsContext,
        size: CGSize,
        phase: TimeInterval
    ) {
        let characters = context.resolve(
            Text(verbatim: "relaxin")
                .font(Theme.font)
                .foregroundColor(Theme.foreground)
        )

        TerminalCharacterPattern(size: size, phase: phase).forEachWord { point in
            context.draw(characters, at: point, anchor: .leading)
        }
    }
}

private struct StaticTerminalCharacterBackground: View {
    var body: some View {
        SwiftUI.Color.clear
            .overlay {
                Image(uiImage: TerminalCharacterBackgroundImage.current)
                    .renderingMode(.template)
                    .resizable()
                    .aspectRatio(contentMode: .fill)
                    .foregroundStyle(Theme.foreground)
            }
    }
}
