//
//  HomeViewController+Maintenance.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Foundation

extension HomeViewController {
    enum LogExportState: Equatable {
        case idle
        case preparing(UUID)
        case ready(URL)

        var archiveURL: URL? {
            guard case let .ready(url) = self else { return nil }
            return url
        }

        var isPreparing: Bool {
            guard case .preparing = self else { return false }
            return true
        }
    }

    var kernelcacheExportURL: URL? {
        let stagedKernelcacheURL = runtime.dataDirectory.appendingPathComponent(
            "kernelcache",
            isDirectory: false
        )
        return FileManager.default.isReadableFile(atPath: stagedKernelcacheURL.path)
            ? stagedKernelcacheURL
            : nil
    }

    func prepareLogExport() {
        guard !logExportState.isPreparing else { return }

        let request = UUID()
        logExportState = .preparing(request)
        Task {
            do {
                let url = try await AppLog.makeExportArchive(
                    in: runtime.temporaryDirectory
                )
                guard logExportState == .preparing(request) else {
                    try? FileManager.default.removeItem(at: url)
                    return
                }
                logExportState = .ready(url)
            } catch {
                guard logExportState == .preparing(request) else { return }
                logExportState = .idle
                AppLog.error(Self.self, "log export failed: \(error.localizedDescription)")
                present(
                    Presentation.Alert(
                        title: String(
                            localized: "Export Failed",
                            bundle: runtime.resourceBundle
                        ),
                        message: error.localizedDescription
                    )
                )
            }
        }
    }

    func showSoftwareLicenseUnavailable() {
        let text = RelaxinCredits.softwareLicenseUnavailable(in: runtime.resourceBundle)
        AppLog.error(Self.self, text.message)
        present(Presentation.Alert(title: text.title, message: text.message))
    }

    func showKernelcacheUnavailable() {
        let message = String(
            localized: "The kernelcache is not readable.",
            bundle: runtime.resourceBundle
        )
        AppLog.error(Self.self, message)
        present(
            Presentation.Alert(
                title: String(
                    localized: "Export Failed",
                    bundle: runtime.resourceBundle
                ),
                message: message
            )
        )
    }

    func resetRelaxin() {
        logExportState = .idle
        do {
            try RelaxinReset.perform(runtime: runtime)
            configuration = JailbreakConfiguration(defaults: runtime.defaults)
            engineSession.reset()
            screen = .home
            present(
                Presentation.Alert(
                    title: String(
                        localized: "Relaxin Reset",
                        bundle: runtime.resourceBundle
                    ),
                    message: String(
                        localized: "Relaxin settings and caches were cleared.",
                        bundle: runtime.resourceBundle
                    )
                )
            )
        } catch {
            AppLog.error(Self.self, "reset failed: \(error.localizedDescription)")
            present(
                Presentation.Alert(
                    title: String(
                        localized: "Reset Failed",
                        bundle: runtime.resourceBundle
                    ),
                    message: error.localizedDescription
                )
            )
        }
    }
}
