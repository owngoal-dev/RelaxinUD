import Darwin
import Foundation
import iDownload

let iDownloadCommands: [String: iDownloadCmd] = [
    "help": { handler, _, _ in
        try handler.sendline("")
    },
    "cd": { handler, _, arguments in
        guard arguments.count == 1 else {
            try handler.sendline("Usage: cd <directory>")
            return
        }

        let resolvedDirectory = handler.resolve(path: arguments[0])
        var fileInfo = stat()
        guard stat(resolvedDirectory, &fileInfo) == 0 else {
            try handler.printError(errno: errno, cmd: "cd")
        }
        guard fileInfo.st_mode & mode_t(S_IFMT) == mode_t(S_IFDIR) else {
            try handler.printError(errno: ENOTDIR, cmd: "cd")
        }
        handler.cwd = URL(fileURLWithPath: resolvedDirectory).standardizedFileURL
    },
    "ls": { handler, _, arguments in
        if arguments.isEmpty {
            try listItems(handler: handler, path: "")
        } else {
            for path in arguments {
                try listItems(handler: handler, path: path)
            }
        }
    }
]

private func listItems(handler: iDownloadHandler, path: String) throws {
    let resolvedPath = handler.resolve(path: path)
    var fileInfo = stat()
    guard stat(resolvedPath, &fileInfo) == 0 else {
        try handler.printError(errno: errno, cmd: "ls")
    }

    if fileInfo.st_mode & mode_t(S_IFMT) != mode_t(S_IFDIR) {
        try sendListItem(handler: handler, path: resolvedPath, displayName: resolvedPath)
        return
    }

    errno = 0
    guard let directory = opendir(resolvedPath) else {
        try handler.printError(errno: errno, cmd: "ls")
    }
    defer { closedir(directory) }

    var entryNames: [String] = []
    while let entry = readdir(directory) {
        let name = withUnsafePointer(to: &entry.pointee.d_name) { pointer in
            pointer.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) {
                String(cString: $0)
            }
        }
        entryNames.append(name)
    }
    let directoryReadError = errno
    guard directoryReadError == 0 else {
        try handler.printError(errno: directoryReadError, cmd: "ls")
    }

    for name in entryNames.sorted() {
        let itemPath = URL(fileURLWithPath: resolvedPath).appendingPathComponent(name).path
        do {
            try sendListItem(handler: handler, path: itemPath, displayName: name)
        } catch iDownloadError.custom(let message) {
            try handler.sendline("ls: \(name): \(message)")
        }
    }
}

private func sendListItem(handler: iDownloadHandler, path: String, displayName: String) throws {
    var fileInfo = stat()
    guard lstat(path, &fileInfo) == 0 else {
        throw iDownloadError.custom(String(cString: strerror(errno)))
    }

    let fileType = fileInfo.st_mode & mode_t(S_IFMT)
    let typeCharacter: Character
    switch fileType {
    case mode_t(S_IFDIR):
        typeCharacter = "d"
    case mode_t(S_IFLNK):
        typeCharacter = "l"
    case mode_t(S_IFBLK):
        typeCharacter = "b"
    case mode_t(S_IFCHR):
        typeCharacter = "c"
    case mode_t(S_IFSOCK):
        typeCharacter = "s"
    case mode_t(S_IFREG):
        typeCharacter = "-"
    default:
        typeCharacter = "?"
    }

    let permissions = permissionString(mode: fileInfo.st_mode)
    let owner = getpwuid(fileInfo.st_uid).map { String(cString: $0.pointee.pw_name) } ?? "???"
    let group = getgrgid(fileInfo.st_gid).map { String(cString: $0.pointee.gr_name) } ?? "???"
    var itemDescription = displayName
    if fileType == mode_t(S_IFLNK), let destination = symbolicLinkDestination(path: path) {
        itemDescription += " -> \(destination)"
    }

    let modificationDate = Date(timeIntervalSince1970: TimeInterval(fileInfo.st_mtimespec.tv_sec))
    let dateFormatter = DateFormatter()
    dateFormatter.dateFormat = "MMM dd HH:mm"
    try handler.sendline(
        "\(typeCharacter)\(permissions)\t\(owner)\t\(group)\t\(fileInfo.st_size)\t"
            + "\(dateFormatter.string(from: modificationDate)) \(itemDescription)"
    )
}

private func permissionString(mode: mode_t) -> String {
    func triplet(_ permissionBits: mode_t) -> String {
        let read = permissionBits & 0o4 == 0o4 ? "r" : "-"
        let write = permissionBits & 0o2 == 0o2 ? "w" : "-"
        let execute = permissionBits & 0o1 == 0o1 ? "x" : "-"
        return read + write + execute
    }

    return triplet(mode >> 6) + triplet(mode >> 3) + triplet(mode)
}

private func symbolicLinkDestination(path: String) -> String? {
    var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
    let length = readlink(path, &buffer, buffer.count - 1)
    guard length >= 0 else {
        return nil
    }
    return String(decoding: buffer.prefix(Int(length)).map(UInt8.init(bitPattern:)), as: UTF8.self)
}
