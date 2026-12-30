import Foundation
import iDownload

final class RelaxinIDownloadKRWHandler: KRWHandler {
    func getSupportedActions() -> KRWOptions {
        var supportedActions: KRWOptions = [.virtRW, .physRW, .PPLBypass]
        if rlx_idownload_kalloc_supported() {
            supportedActions.insert(.kalloc)
        }
        return supportedActions
    }

    func getInfo() throws -> (kernelBase: UInt64, slide: UInt64) {
        (rlx_idownload_kernel_base(), rlx_idownload_kernel_slide())
    }

    func resolveAddress(forName _: String) throws -> KRWAddress? {
        nil
    }

    func kread(address: KRWAddress, size: UInt) throws -> Data {
        guard size <= Int.max else {
            throw KRWError.readFailed
        }

        let byteCount = Int(size)
        let buffer = UnsafeMutableRawPointer.allocate(
            byteCount: max(byteCount, 1),
            alignment: MemoryLayout<UInt8>.alignment
        )
        defer { buffer.deallocate() }

        let status = address.options.contains(.physical)
            ? physreadbuf(address.address, buffer, byteCount)
            : kreadbuf_protected(address.address, buffer, byteCount)
        guard status == 0 else {
            throw KRWError.readFailed
        }
        return Data(bytes: buffer, count: byteCount)
    }

    func kwrite(address: KRWAddress, data: Data) throws {
        let status = data.withUnsafeBytes { bytes in
            address.options.contains(.physical)
                ? physwritebuf(address.address, bytes.baseAddress, bytes.count)
                : kwritebuf_protected(address.address, bytes.baseAddress, bytes.count)
        }
        guard status == 0 else {
            throw KRWError.writeFailed
        }
    }

    func kalloc(size: UInt) throws -> UInt64 {
        guard rlx_idownload_kalloc_supported() else {
            throw KRWError.notSupported
        }

        var address: UInt64 = 0
        guard rlx_idownload_kalloc(&address, UInt64(size)) == 0 else {
            throw KRWError.customError(
                description: "Kernel memory allocation failed"
            )
        }
        return address
    }

    func kfree(address _: UInt64) throws {
        throw KRWError.notSupported
    }

    func kcall(
        func _: KRWAddress,
        a1 _: UInt64,
        a2 _: UInt64,
        a3 _: UInt64,
        a4 _: UInt64,
        a5 _: UInt64,
        a6 _: UInt64,
        a7 _: UInt64,
        a8 _: UInt64
    ) throws -> UInt64 {
        throw KRWError.notSupported
    }
}
