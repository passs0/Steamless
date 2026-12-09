import Foundation

public struct Variant10x86Unpacker: SteamlessUnpacker {
    public let name = "SteamStub Variant 1.0 (x86)"
    public let description = "Unpacker for 32-bit SteamStub Variant 1.0."

    public init() {}

    public func canProcessFile(_ pe: PEFile) -> Bool {
        guard !pe.is64Bit,
              let bindIdx = pe.sectionIndex(named: ".bind")
        else { return false }
        let bindData = pe.sectionData[bindIdx]
        return PatternScanner.find("60 81 EC 00 10 00 00 BE ?? ?? ?? ?? B9 6A", in: bindData) != nil
    }

    public func processFile(_ pe: PEFile, options: SteamlessOptions, log: (String, LogMessageType) -> Void) -> Bool {
        log("File is packed with SteamStub Variant 1.0!", .information)
        log("Step 1 - Read, decode and validate the SteamStub DRM header.", .information)

        guard let bindIdx = pe.sectionIndex(named: ".bind") else { return false }
        let bindData = pe.sectionData[bindIdx]
        guard let sigOffset = PatternScanner.find("60 81 EC 00 10 00 00 BE ?? ?? ?? ?? B9 6A", in: bindData),
              let headerPtr = BinaryIO.readUInt32(bindData, at: sigOffset + 8),
              let dwordCount = BinaryIO.readUInt32(bindData, at: sigOffset + 13)
        else { return false }

        let headerSize = Int(dwordCount) * 4
        let imageBase32 = UInt32(truncatingIfNeeded: pe.imageBase)
        guard let headerFileOff = pe.fileOffset(fromRva: headerPtr &- imageBase32),
              Int(headerFileOff) + headerSize <= pe.fileData.count
        else { return false }

        var headerData = Data(pe.fileData[Int(headerFileOff)..<(Int(headerFileOff) + headerSize)])
        for i in 0..<headerSize {
            headerData[i] ^= UInt8(truncatingIfNeeded: i &* i)
        }

        // BindFunction is at offset 8 in SteamStub32Var10Header
        guard let bindFunction = BinaryIO.readUInt32(headerData, at: 8),
              (bindFunction &- imageBase32) == pe.addressOfEntryPoint
        else { return false }

        guard let oepOffset = PatternScanner.find("61 B8 ?? ?? ?? ?? FF E0", in: bindData),
              let oepVA = BinaryIO.readUInt32(bindData, at: oepOffset + 2)
        else { return false }

        let originalEntryPoint = oepVA &- imageBase32

        log("Step 2 - Handle .bind section.", .information)
        if !options.keepBindSection {
            if !pe.removeSection(named: ".bind") { return false }
            log(" --> .bind section was removed from the file.", .debug)
        } else {
            log(" --> .bind section was kept in the file.", .debug)
        }

        log("Step 3 - Rebuild and save the unpacked file.", .information)
        pe.rebuildSections(realign: !options.dontRealignSections)

        let outData = pe.buildUnpackedData(
            entryPoint: originalEntryPoint,
            zeroDosStub: options.zeroDosStubData,
            recalculateChecksum: options.recalculateFileChecksum
        )

        let unpackedPath = pe.filePath + ".unpacked.exe"
        do {
            try outData.write(to: URL(fileURLWithPath: unpackedPath))
            log(" --> Unpacked file saved to disk!", .success)
            log(" --> File Saved As: \(unpackedPath)", .success)
            if options.recalculateFileChecksum {
                log(" --> Unpacked file updated with new checksum!", .success)
            }
            return true
        } catch {
            log(" --> Error trying to save unpacked file!", .error)
            return false
        }
    }
}
