//
//  LiveTerminalCharacterView.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

/// Moves one layer per word, so that a frame costs no drawing while the engine runs.
final class LiveTerminalCharacterView: UIView {
    private static let phaseSpeed = 0.18

    private var wordImage: UIImage?
    private var wordLayers: [CALayer] = []
    private var displayLink: CADisplayLink?

    override func didMoveToWindow() {
        super.didMoveToWindow()
        // The display link holds on to the view until it is invalidated.
        displayLink?.invalidate()
        displayLink = nil
        guard window != nil else { return }

        let displayLink = CADisplayLink(target: self, selector: #selector(step(_:)))
        displayLink.preferredFrameRateRange = CAFrameRateRange(minimum: 20, maximum: 30, preferred: 24)
        displayLink.add(to: .main, forMode: .common)
        self.displayLink = displayLink
    }

    override func traitCollectionDidChange(_ previousTraitCollection: UITraitCollection?) {
        super.traitCollectionDidChange(previousTraitCollection)
        guard traitCollection.hasDifferentColorAppearance(comparedTo: previousTraitCollection)
            || traitCollection.displayScale != previousTraitCollection?.displayScale
        else {
            return
        }
        wordImage = nil
        setNeedsLayout()
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        placeWords()
    }

    @objc private func step(_: CADisplayLink) {
        placeWords()
    }

    private func placeWords() {
        let pattern = TerminalCharacterPattern(
            size: bounds.size,
            phase: Date.timeIntervalSinceReferenceDate * Self.phaseSpeed
        )
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        defer { CATransaction.commit() }

        if wordImage == nil {
            let image = makeWordImage()
            wordImage = image
            for wordLayer in wordLayers {
                show(image, in: wordLayer)
            }
        }

        var count = 0
        pattern.forEachWord { point in
            if count == wordLayers.count {
                addWordLayer()
            }
            wordLayers[count].position = point
            count += 1
        }
        while wordLayers.count > count {
            wordLayers.removeLast().removeFromSuperlayer()
        }
    }

    private func addWordLayer() {
        let wordLayer = CALayer()
        // The pattern gives the leading center of a word.
        wordLayer.anchorPoint = CGPoint(x: 0, y: 0.5)
        if let wordImage {
            show(wordImage, in: wordLayer)
        }
        layer.addSublayer(wordLayer)
        wordLayers.append(wordLayer)
    }

    private func show(_ image: UIImage, in wordLayer: CALayer) {
        wordLayer.contents = image.cgImage
        wordLayer.contentsScale = image.scale
        wordLayer.bounds = CGRect(origin: .zero, size: image.size)
    }

    private func makeWordImage() -> UIImage {
        let word = NSAttributedString(
            string: "relaxin",
            attributes: [
                .font: Theme.font,
                .foregroundColor: Theme.foreground.resolvedColor(with: traitCollection),
            ]
        )
        let size = word.size()
        return UIGraphicsImageRenderer(
            size: CGSize(width: ceil(size.width), height: ceil(size.height)),
            format: UIGraphicsImageRendererFormat(for: traitCollection)
        ).image { _ in
            word.draw(at: .zero)
        }
    }
}
