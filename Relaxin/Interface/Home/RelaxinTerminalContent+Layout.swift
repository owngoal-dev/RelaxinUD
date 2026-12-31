//
//  RelaxinTerminalContent+Layout.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import UIKit

extension RelaxinTerminalContent {
    private static let deviceKeyWidth = 8
    private static let dividerWidth = 25
    private static let markerWidth = 2

    static func commandLines(
        prompt: String,
        command: String,
        output: [TerminalOutputLine]
    ) -> [NSAttributedString] {
        let commandLine = NSMutableAttributedString(
            attributedString: TerminalStyle.accent("\(prompt)\t")
        )
        commandLine.append(TerminalStyle.plain(command))
        var lines = [
            TerminalStyle.plain(""),
            TerminalStyle.indented(commandLine, toColumn: markerWidth),
        ]
        if !output.isEmpty {
            lines.append(TerminalStyle.plain(""))
            lines.append(contentsOf: output.flatMap(render))
        }
        return lines
    }

    private static func render(_ line: TerminalOutputLine) -> [NSAttributedString] {
        var heading = line.label
        if let position = line.position, let count = line.count {
            heading = String(format: "%02d/%02d ", position, count) + heading
        }
        let styledHeading = switch line.status {
        case .info:
            TerminalStyle.dim("●\t" + heading)
        case .running:
            TerminalStyle.accent("●\t" + heading)
        case .succeeded:
            TerminalStyle.accent("✓\t" + heading)
        case .failed:
            TerminalStyle.danger("×\t" + heading)
        }
        let lines = [TerminalStyle.indented(styledHeading, toColumn: markerWidth)]
        guard line.status == .running || line.status == .failed else {
            return lines
        }

        return lines + line.details.enumerated().map { index, detail in
            TerminalStyle.detail(
                compactDetail(detail),
                guide: index == line.details.indices.last ? .last : .branch
            )
        }
    }

    private static func compactDetail(_ detail: String) -> String {
        detail.replacingOccurrences(of: "kernel_base=", with: "kbase=")
    }

    static func baseLines(
        isJailbroken: Bool,
        resourceBundle: Bundle
    ) -> [NSAttributedString] {
        let report: [(String, String)] = [
            ("os", DeviceInfo.os),
            ("host", DeviceInfo.host),
            ("kernel", DeviceInfo.kernel),
            ("build", AppInfo.displayVersion(in: resourceBundle)),
            ("uptime", DeviceInfo.uptime),
        ]
        let reportLines = report.map { key, value in
            let line = NSMutableAttributedString(attributedString: TerminalStyle.accent("\(key)\t"))
            line.append(TerminalStyle.plain(value))
            return TerminalStyle.indented(line, toColumn: deviceKeyWidth)
        }
        return bannerLines(isJailbroken: isJailbroken, resourceBundle: resourceBundle)
            + reportLines
            + [TerminalStyle.rule(columns: dividerWidth)]
    }

    private static func bannerLines(
        isJailbroken: Bool,
        resourceBundle: Bundle
    ) -> [NSAttributedString] {
        let bannerTop = "█▀█ █▀▀ █   ▄▀█ ▀▄▀ █ █▄ █"
        let bannerBottom = "█▀▄ ██▄ █▄▄ █▀█ █ █ █ █ ▀█"
        let bottomLine = NSMutableAttributedString(
            attributedString: TerminalStyle.blocks(bannerBottom + " ")
        )
        bottomLine.append(
            TerminalStyle.blocks(
                "▄",
                color: isJailbroken ? Theme.terminalDanger : Theme.terminalAccent
            )
        )
        return [
            TerminalStyle.blocks(bannerTop),
            bottomLine,
            TerminalStyle.plain(""),
            TerminalStyle.dim("iOS \(AppInfo.minimumOSVersion(in: resourceBundle)) and later"),
            TerminalStyle.rule(columns: dividerWidth),
        ]
    }
}
