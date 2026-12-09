import Foundation

/// Coordinates PE detection and unpacking across all SteamStub variant unpackers.
public final class SteamlessEngine: Sendable {
    public let unpackers: [any SteamlessUnpacker]

    public init() {
        self.unpackers = [
            Variant10x86Unpacker(),
            Variant20x86Unpacker(),
            Variant21x86Unpacker(),
            Variant30Unpacker(is64BitTarget: false),
            Variant30Unpacker(is64BitTarget: true),
            Variant31Unpacker(is64BitTarget: false),
            Variant31Unpacker(is64BitTarget: true)
        ]
    }

    public func unpack(
        filePath: String,
        options: SteamlessOptions = SteamlessOptions(),
        onLog: @escaping (SteamlessLogEntry) -> Void
    ) -> UnpackResult {
        func emit(_ source: String, _ message: String, _ type: LogMessageType) {
            if !options.verboseOutput && type == .debug { return }
            onLog(SteamlessLogEntry(source: source, message: message, type: type))
        }

        let pe = PEFile(filePath: filePath)
        guard pe.parse() else {
            emit("Steamless", "Invalid or unreadable PE file: \(filePath)", .error)
            return UnpackResult(success: false, unpackerName: nil, outputPath: nil)
        }

        for unpacker in unpackers {
            if unpacker.canProcessFile(pe) {
                let ok = unpacker.processFile(pe, options: options) { msg, type in
                    emit(unpacker.name, msg, type)
                }
                let outputPath = ok ? filePath + ".unpacked.exe" : nil
                if ok {
                    emit("Steamless", "Successfully unpacked file!", .success)
                    return UnpackResult(success: true, unpackerName: unpacker.name, outputPath: outputPath)
                } else {
                    emit("Steamless", "Failed to unpack file with \(unpacker.name).", .error)
                    return UnpackResult(success: false, unpackerName: unpacker.name, outputPath: nil)
                }
            }
        }

        emit("Steamless", "All unpackers failed to unpack file (no matching SteamStub variant detected).", .error)
        return UnpackResult(success: false, unpackerName: nil, outputPath: nil)
    }
}
