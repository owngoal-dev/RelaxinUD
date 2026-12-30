import Dispatch
import Foundation
import iDownload

bypass_jetsam_for_process(getpid())

guard setenv("HOME", "/var/root", 1) == 0 else {
    NSLog("idownloadd: failed to configure the virtual home directory: %d", errno)
    exit(errno)
}

let primitiveStatus = jbclient_initialize_primitives()
guard primitiveStatus == 0 else {
    NSLog("idownloadd: failed to initialize kernel primitives: %d", primitiveStatus)
    exit(primitiveStatus)
}

signal(SIGTERM, SIG_IGN)
let terminationSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
terminationSource.setEventHandler {
    physrw_pte_prepare_for_process_exit()
    exit(0)
}
terminationSource.resume()

guard chdir("/") == 0 else {
    NSLog("idownloadd: failed to enter the RootHide virtual root: %d", errno)
    exit(errno)
}

do {
    try launch_iDownload(
        krw: RelaxinIDownloadKRWHandler(),
        otherCmds: iDownloadCommands
    )
} catch {
    NSLog("idownloadd: failed to launch iDownload: %@", String(describing: error))
    exit(1)
}

withExtendedLifetime(terminationSource) {
    RunLoop.main.run()
}
