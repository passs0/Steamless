import Foundation

public struct Variant20x86Unpacker: SteamlessUnpacker {
    public let name = "SteamStub Variant 2.0 (x86)"
    public let description = "Unpacker for 32-bit SteamStub Variant 2.0."

    private enum DrmFlags {
        static let useEncodedCodeSection: UInt32 = 0x04
    }

    public init() {}

    public func canProcessFile(_ pe: PEFile) -> Bool {
        guard !pe.is64Bit,
              let bindIdx = pe.sectionIndex(named: ".bind")
        else { return false }
        let bindData = pe.sectionData[bindIdx]
        return PatternScanner.find("53 51 52 56 57 55 8B EC 81 EC 00 10 00 00 BE", in: bindData) != nil
    }

    public func processFile(_ pe: PEFile, options: SteamlessOptions, log: (String, LogMessageType) -> Void) -> Bool {
        log("File is packed with SteamStub Variant 2.0!", .information)
        log("Step 1 - Read, disassemble and decode the SteamStub DRM header.", .information)

        guard let entryOffset = pe.fileOffset(fromRva: pe.addressOfEntryPoint),
              entryOffset >= 4,
              BinaryIO.readUInt32(pe.fileData, at: Int(entryOffset) - 4) == 0xC0DEC0DE
        else { return false }

        let imageBase32 = UInt32(truncatingIfNeeded: pe.imageBase)
        let entrySlice = pe.fileData.subdata(in: Int(entryOffset)..<min(Int(entryOffset) + 4096, pe.fileData.count))
        let instructions = X86Decoder.decode(entrySlice, maxBytes: 4096)

        var structOffset: UInt32 = 0
        var structSize: Int = 0
        var found = false
        for inst in instructions {
            if inst.mnemonic == .movRegImm {
                if structOffset == 0 {
                    structOffset = inst.immediate &- imageBase32
                } else {
                    structSize = Int(inst.immediate) * 4
                    found = true
                    break
                }
            }
        }
        guard found, structOffset > 0, structSize > 0,
              let hdrFileOff = pe.fileOffset(fromRva: structOffset),
              Int(hdrFileOff) + structSize <= pe.fileData.count
        else { return false }

        var headerData = Data(pe.fileData[Int(hdrFileOff)..<(Int(hdrFileOff) + structSize)])
        _ = SteamCrypto.steamXor(&headerData, size: structSize, initialKey: 0)

        let flagsOffset: Int
        let oepOffset: Int
        let codeVaOffset: Int
        let codeSizeOffset: Int
        let codeXorKeyOffset: Int

        switch structSize {
        case 856:
            flagsOffset = 20; oepOffset = 40; codeVaOffset = 44; codeSizeOffset = 48; codeXorKeyOffset = 52
        case 884, 952:
            flagsOffset = 24; oepOffset = 44; codeVaOffset = 48; codeSizeOffset = 52; codeXorKeyOffset = 56
        default:
            log("Invalid/unknown variant header size: \(structSize)", .error)
            return false
        }

        guard let flags = BinaryIO.readUInt32(headerData, at: flagsOffset),
              let oepVA = BinaryIO.readUInt32(headerData, at: oepOffset),
              let codeVA = BinaryIO.readUInt32(headerData, at: codeVaOffset),
              let codeSize = BinaryIO.readUInt32(headerData, at: codeSizeOffset),
              let codeXorKey = BinaryIO.readUInt32(headerData, at: codeXorKeyOffset)
        else { return false }

        log("Step 2 - Read, decrypt and process the main code section.", .information)
        var codeSectionRva = pe.baseOfCode
        if options.useExperimentalFeatures && codeVA != 0 {
            codeSectionRva = pe.rva(fromVa: UInt64(codeVA))
        }

        guard let codeSecIdx = pe.ownerSectionIndex(forRva: codeSectionRva) else { return false }
        let codeSec = pe.sections[codeSecIdx]
        guard codeSec.pointerToRawData != 0, codeSec.sizeOfRawData != 0 else { return false }

        var overriddenCode: (Int, Data)?
        if (flags & DrmFlags.useEncodedCodeSection) != 0 {
            guard let secFileOff = pe.fileOffset(fromRva: codeSec.virtualAddress),
                  Int(secFileOff) + Int(codeSec.sizeOfRawData) <= pe.fileData.count
            else { return false }

            var codeData = Data(pe.fileData[Int(secFileOff)..<(Int(secFileOff) + Int(codeSec.sizeOfRawData))])
            var key = codeXorKey
            var off = 0
            let dwordCount = Int(codeSize >> 2)
            for _ in 0..<dwordCount {
                guard off + 4 <= codeData.count else { break }
                let val1 = BinaryIO.readUInt32(codeData, at: off) ?? 0
                let val2 = val1 ^ key
                key = val1
                BinaryIO.writeUInt32(val2, to: &codeData, at: off)
                off += 4
            }
            overriddenCode = (codeSecIdx, codeData)
        }

        log("Step 3 - Prepare the file sections.", .information)
        var finalCodeIdx = codeSecIdx
        if !options.keepBindSection {
            let bindIdx = pe.sectionIndex(named: ".bind")
            if !pe.removeSection(named: ".bind") { return false }
            if let bIdx = bindIdx, bIdx < finalCodeIdx {
                finalCodeIdx -= 1
            }
            log(" --> .bind section was removed from the file.", .debug)
        } else {
            log(" --> .bind section was kept in the file.", .debug)
        }

        pe.rebuildSections(realign: !options.dontRealignSections)

        log("Step 4 - Rebuild and save the unpacked file.", .information)
        let overrideParam = overriddenCode.map { (finalCodeIdx, $0.1) }
        let outData = pe.buildUnpackedData(
            entryPoint: pe.rva(fromVa: UInt64(oepVA)),
            zeroDosStub: options.zeroDosStubData,
            recalculateChecksum: options.recalculateFileChecksum,
            overriddenSection: overrideParam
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
