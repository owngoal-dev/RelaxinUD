//
//  OptionListView.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

struct OptionListContent<Action: Hashable> {
    var entries: [OptionListItem<Action>]
    var preferredSelection: Action?
    var secondaryActions: Set<Action> = []
    var shareItems: [Action: URL] = [:]
    var loadingActions: Set<Action> = []
    var isEnabled = true
}

/// A list of commands with a single selection, moved by touch or by the volume buttons.
final class OptionListView<Action: Hashable>: UIView {
    var onSelect: (Action) -> Void = { _ in }
    var onShare: (URL, UIView) -> Void = { _, _ in }
    /// Called with the row of the new selection.
    var onSelectionChange: (UIView) -> Void = { _ in }

    var isVolumeButtonInputEnabled = true {
        didSet { updateVolumeButtonInput() }
    }

    private let style: OptionListStyle
    private let stackView = UIStackView()
    private var content = OptionListContent<Action>(entries: [])
    private var rows: [OptionRow] = []
    private var selected: Action?
    private var pendingAction: Task<Void, Never>?
    private lazy var volumeButtonInput = VolumeButtonInput(
        onTap: { [weak self] in self?.moveSelection($0) },
        onLongPress: { [weak self] in self?.activateSelection() }
    )

    private var defaultSelection: Action? {
        if let preferredSelection = content.preferredSelection,
           content.entries.contains(where: { $0.id == preferredSelection })
        {
            return preferredSelection
        }
        return content.entries.first?.id
    }

    init(style: OptionListStyle = .standard) {
        self.style = style
        super.init(frame: .zero)

        stackView.axis = .vertical
        stackView.alignment = .leading
        stackView.spacing = OptionListLayout.rowSpacing
        stackView.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stackView)
        NSLayoutConstraint.activate([
            stackView.topAnchor.constraint(equalTo: topAnchor),
            stackView.leadingAnchor.constraint(equalTo: leadingAnchor),
            stackView.trailingAnchor.constraint(equalTo: trailingAnchor),
            stackView.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])
    }

    @available(*, unavailable)
    required init?(coder _: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func willMove(toWindow newWindow: UIWindow?) {
        super.willMove(toWindow: newWindow)
        guard newWindow == nil else { return }
        cancelPendingAction()
        // While there is a window, the monitor can still give the volume display back to its scene.
        volumeButtonInput.stop()
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        updateVolumeButtonInput()
    }

    /// Other entries make a new list, with the selection back at its default.
    func apply(_ content: OptionListContent<Action>) {
        let previous = self.content
        self.content = content

        if content.entries.map(\.id) != previous.entries.map(\.id) {
            cancelPendingAction()
            volumeButtonInput.cancelPress()
            rebuildRows()
            selected = defaultSelection
            updateRows()
            reportSelection()
        } else {
            updateRows()
            if content.preferredSelection != previous.preferredSelection {
                select(defaultSelection)
            }
        }
        updateVolumeButtonInput()
    }

    func cancelPendingAction() {
        pendingAction?.cancel()
        pendingAction = nil
    }

    private func rebuildRows() {
        for row in rows {
            row.removeFromSuperview()
        }
        rows = content.entries.map { entry in
            let row = OptionRow()
            row.addAction(
                UIAction { [weak self] _ in self?.select(entry.id) },
                for: .touchDown
            )
            row.addAction(
                UIAction { [weak self] _ in self?.activate(entry.id) },
                for: .touchUpInside
            )
            stackView.addArrangedSubview(row)
            return row
        }
    }

    private func updateRows() {
        for (entry, row) in zip(content.entries, rows) {
            let isSelected = entry.id == selected
            let isLoading = content.loadingActions.contains(entry.id)
            let color = if isSelected {
                style.accent
            } else if content.secondaryActions.contains(entry.id) {
                style.secondaryForeground
            } else {
                style.foreground
            }
            row.isEnabled = content.isEnabled && !isLoading
            row.configure(
                title: entry.title,
                font: isSelected ? Theme.boldFont : Theme.font,
                color: color,
                marker: isLoading ? .loading : isSelected ? .selection : .none,
                markerColor: style.accent
            )
        }
    }

    private func updateVolumeButtonInput() {
        if isVolumeButtonInputEnabled, window != nil, !content.entries.isEmpty {
            volumeButtonInput.start(attachedTo: self)
        } else {
            volumeButtonInput.stop()
        }
    }

    private func row(for action: Action) -> OptionRow? {
        content.entries.firstIndex { $0.id == action }.map { rows[$0] }
    }

    private func reportSelection() {
        guard let selected, let row = row(for: selected) else { return }
        onSelectionChange(row)
    }

    private func select(_ action: Action?) {
        guard selected != action else { return }
        selected = action
        updateRows()
        reportSelection()
    }

    private func activate(_ action: Action) {
        select(action)
        cancelPendingAction()
        if let url = content.shareItems[action] {
            onShare(url, row(for: action) ?? self)
            return
        }

        // Lets the new selection reach the screen before the action takes over.
        pendingAction = Task { [weak self] in
            do {
                try await Task.sleep(for: .milliseconds(50))
            } catch {
                return
            }
            guard let self, selected == action else { return }
            onSelect(action)
        }
    }

    private func moveSelection(_ direction: VolumeButtonDirection) {
        let entries = content.entries
        guard let selectedIndex = entries.firstIndex(where: { $0.id == selected }) else { return }

        let targetIndex = switch direction {
        case .up:
            (selectedIndex + entries.count - 1) % entries.count
        case .down:
            (selectedIndex + 1) % entries.count
        }
        select(entries[targetIndex].id)
    }

    private func activateSelection() {
        guard let selected, !content.loadingActions.contains(selected) else { return }
        activate(selected)
    }
}
