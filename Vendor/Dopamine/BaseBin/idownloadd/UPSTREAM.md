# Upstream sources

`Dependencies/iDownload` is vendored from Pinauten GmbH's iDownload at
commit `62920e864f06af4b0a50a0aa9b6e0a7c7bd83a6f`.

The build reuses `Dependencies/SwiftUtils`, whose sources match
SwiftUtils commit `1d37faabb4c58b3152394c9b6e1c1a68507646b9`.

The vendored iDownload sources remain unchanged. Relaxin overrides the public
`cd` and `ls` backend-command hooks in `Sources/iDownloadCmds.swift` so their
filesystem calls bind directly to RootHide's `libvrootapi`; this keeps `/` at
the jailbreak root and exposes the real root below `/rootfs`.
