//
//  ColdLaunchAutorun.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Combine
import Foundation

/// One idle-start opportunity for the lifetime of the app process.
@MainActor
final class ColdLaunchAutorun: ObservableObject {
    static let shared = ColdLaunchAutorun(bundle: .main)

    enum State: Equatable {
        case pending
        case countingDown(Int)
        case finished
    }

    @Published private(set) var state: State
    let configuration: AutorunConfiguration?
    private let countdownSeconds: Int
    private var countdown: Task<Void, Never>?
    private var idleTimerLease: IdleTimerLease?

    init(bundle: Bundle) {
        var loadedConfiguration: AutorunConfiguration?
        for directory in Self.markerDirectories(bundleURL: bundle.bundleURL) {
            let jsonMarker = directory.appendingPathComponent("autorun.json")
            if Self.isRegularFile(jsonMarker) {
                do {
                    loadedConfiguration = try AutorunConfiguration(
                        jsonData: Data(contentsOf: jsonMarker)
                    )
                } catch {
                    loadedConfiguration = nil
                    AppLog.error(Self.self, "cold launch autorun configuration invalid")
                }
                break
            }
            let legacyMarker = directory.appendingPathComponent("autorun")
            if Self.isRegularFile(legacyMarker) {
                loadedConfiguration = .legacy(
                    countdownContents: try? String(contentsOf: legacyMarker, encoding: .utf8)
                )
                break
            }
        }
        configuration = loadedConfiguration
        countdownSeconds = loadedConfiguration?.countdownSeconds
            ?? AutorunConfiguration.defaults.countdownSeconds
        state = loadedConfiguration == nil ? .finished : .pending
    }

    var monitorsInteraction: Bool {
        state != .finished
    }

    var secondsRemaining: Int? {
        guard case let .countingDown(seconds) = state else { return nil }
        return seconds
    }

    func startIfNeeded(canStart: Bool, onDeadline: @escaping @MainActor () -> Void) {
        guard state == .pending else { return }
        guard canStart else {
            cancel()
            return
        }
        let started = ProcessInfo.processInfo.systemUptime
        let deadline = started + TimeInterval(countdownSeconds)
        idleTimerLease = IdleTimerLease()
        state = .countingDown(countdownSeconds)
        AppLog.info(Self.self, "cold launch autorun countdown started seconds=\(countdownSeconds)")
        countdown = Task { [weak self] in
            var nextUpdate = started + 1
            while !Task.isCancelled {
                do {
                    try await Task.sleep(
                        for: .seconds(max(0, nextUpdate - ProcessInfo.processInfo.systemUptime)),
                        tolerance: .zero
                    )
                } catch {
                    return
                }
                guard let self, case .countingDown = state else { return }
                let seconds = max(0, Int(ceil(deadline - ProcessInfo.processInfo.systemUptime)))
                if seconds == 0 {
                    finish()
                    AppLog.info(Self.self, "cold launch autorun countdown completed")
                    onDeadline()
                    return
                }
                state = .countingDown(seconds)
                // Keep ticks aligned to the deadline instead of accumulating scheduling delays.
                nextUpdate = deadline - TimeInterval(seconds - 1)
            }
        }
    }

    func cancel() {
        guard state != .finished else { return }
        finish()
        AppLog.info(Self.self, "cold launch autorun cancelled")
    }

    private func finish() {
        countdown?.cancel()
        countdown = nil
        idleTimerLease?.end()
        idleTimerLease = nil
        state = .finished
    }

    private static func markerDirectories(bundleURL: URL) -> [URL] {
        var directoryPaths = [NSHomeDirectory()]
        let fileManager = FileManager.default
        if let documents = fileManager.urls(
            for: .documentDirectory,
            in: .userDomainMask
        ).first {
            directoryPaths.append(documents.deletingLastPathComponent().path)
        }
        if let library = fileManager.urls(
            for: .libraryDirectory,
            in: .userDomainMask
        ).first {
            directoryPaths.append(library.deletingLastPathComponent().path)
        }
        directoryPaths.append(
            fileManager.temporaryDirectory.deletingLastPathComponent().path
        )

        var seen = Set<String>()
        var directories: [URL] = []
        for path in directoryPaths {
            guard !path.isEmpty else { continue }
            let url = URL(fileURLWithPath: path, isDirectory: true)
                .standardizedFileURL
            guard url.path.contains("/Containers/Data/Application/"), seen.insert(url.path).inserted else { continue }
            directories.append(url)
        }
        directories.append(bundleURL)
        return directories
    }

    private static func isRegularFile(_ url: URL) -> Bool {
        var isDirectory: ObjCBool = false
        return FileManager.default.fileExists(
            atPath: url.path,
            isDirectory: &isDirectory
        ) && !isDirectory.boolValue
    }
}
