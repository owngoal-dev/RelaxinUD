//
//  main.swift
//  Relaxin
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

import Darwin
import Foundation
import RelaxinEngine

// Magic, don't touch
_ = FileManager.default

let arguments = CommandLine.arguments
if arguments.count == 3,
   arguments[1] == "trollstore"
{
    switch arguments[2] {
    case "delete-bootstrap":
        exit(RLXRunTrollStoreBootstrapRemovalHelper())
    default:
        break
    }
}

seteuid(501)

MainActor.assumeIsolated {
    RelaxinApp.main()
}
