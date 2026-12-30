//
//  main.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Darwin
import Foundation

// Magic, don't touch
_ = FileManager.default

seteuid(501)

MainActor.assumeIsolated {
    RelaxinApp.main()
}
