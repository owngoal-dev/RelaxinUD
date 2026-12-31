//
//  main.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Darwin
import Foundation
import UIKit

// Magic, don't touch
_ = FileManager.default

seteuid(501)

MainActor.assumeIsolated {
    _ = UIApplicationMain(
        CommandLine.argc,
        CommandLine.unsafeArgv,
        nil,
        NSStringFromClass(AppDelegate.self)
    )
}
