import Foundation

public struct Variant30Unpacker: SteamlessUnpacker {
    public let is64BitTarget: Bool
    public var name: String {
        is64BitTarget ? "SteamStub Variant 3.0 (x64)" : "SteamStub Variant 3.0 (x86)"
    }
    public var description: String {
        is64BitTarget ? "Unpacker for 64-bit SteamStub Variant 3.0." : "Unpacker for 32-bit SteamStub Variant 3.0."
    }

    private enum DrmFlags {
        static let noEncryption: UInt32 = 0x04
    }

    public init(is64BitTarget: Bool) {
        self.is64BitTarget = is64BitTarget
    }

    public func canProcessFile(_ pe: PEFile) -> Bool {
        guard pe.is64Bit == is64BitTarget, pe.hasSection(".bind") else { return false }
        let headerSize = getHeaderSize(pe)
        return headerSize == 0xB0 || headerSize == 0xD0
    }

    private func getHeaderSize(_ pe: PEFile) -> Int {
        guard let bindIdx = pe.sectionIndex(named: ".bind") else { return 0 }
        let bind = pe.sectionData[bindIdx]

        if is64BitTarget {
            guard PatternScanner.find("E8 00 00 00 00 50 53 51 52 56 57 55 41 50", in: bind) != nil else {
                return 0
            }
            let off = PatternScanner.find("48 8D 91 ?? ?? ?? ?? 48", in: bind)
                ?? PatternScanner.find("48 8D 91 ?? ?? ?? ?? 41", in: bind)
            guard let found = off, let val = BinaryIO.readInt32(bind, at: found + 3) else {
                return 0
            }
            return Int(abs(val))
        } else {
            guard PatternScanner.find("E8 00 00 00 00 50 53 51 52 56 57 55 8B 44 24 1C 2D 05 00 00 00 8B CC 83 E4 F0 51 51 51 50", in: bind) != nil else {
                return 0
            }
            if let off = PatternScanner.find("55 8B EC 81 EC ?? ?? ?? ?? 53 ?? ?? ?? ?? ?? 68", in: bind),
               let val = BinaryIO.readInt32(bind, at: off + 16) {
                return Int(val)
            }
            if let off = PatternScanner.find("55 8B EC 81 EC ?? ?? ?? ?? 53 ?? ?? ?? ?? ?? 8D 83", in: bind),
               let val = BinaryIO.readInt32(bind, at: off + 22) {
                return Int(val)
            }
            return 0
        }
    }

    public func processFile(_ pe: PEFile, options: SteamlessOptions, log: (String, LogMessageType) -> Void) -> Bool {
        log("File is packed with SteamStub Variant 3.0!", .information)
        log("Step 1 - Read, decode and validate the SteamStub DRM header.", .information)

        let headerSize = getHeaderSize(pe)
        guard headerSize > 0,
              let entryFileOff = pe.fileOffset(fromRva: pe.addressOfEntryPoint),
              Int(entryFileOff) >= headerSize
        else { return false }

        var headerData = Data(pe.fileData[(Int(entryFileOff) - headerSize)..<Int(entryFileOff)])
        var xorKey = SteamCrypto.steamXor(&headerData, size: headerSize)
        var tlsAsOep = false
        var tlsOepRva: UInt32 = 0
        var tlsOepOverride: UInt32 = 0

        if BinaryIO.readUInt32(headerData, at: 4) != 0xC0DEC0DE {
            guard let firstTls = pe.tlsInfo?.callbacks.first else { return false }
            let rva = pe.rva(fromVa: firstTls)
            guard let tlsOff = pe.fileOffset(fromRva: rva), Int(tlsOff) >= headerSize else { return false }
            headerData = Data(pe.fileData[(Int(tlsOff) - headerSize)..<Int(tlsOff)])
            xorKey = SteamCrypto.steamXor(&headerData, size: headerSize)
            guard BinaryIO.readUInt32(headerData, at: 4) == 0xC0DEC0DE else { return false }
            tlsAsOep = true
            tlsOepRva = rva
        }

        // Parse SteamStubVar30Header fields
        guard let headerXorKey = BinaryIO.readUInt32(headerData, at: 0),
              let bindSectionOffset = BinaryIO.readUInt32(headerData, at: 20),
              let originalEntryPoint = BinaryIO.readUInt32(headerData, at: 28),
              let payloadSizeRaw = BinaryIO.readUInt32(headerData, at: 36),
              let drmpOffset = BinaryIO.readUInt32(headerData, at: 40),
              let drmpSize = BinaryIO.readUInt32(headerData, at: 44),
              let flags = BinaryIO.readUInt32(headerData, at: 52),
              let codeSectionVA = BinaryIO.readUInt32(headerData, at: 64),
              let hasTlsCallback = BinaryIO.readUInt32(headerData, at: 152)
        else { return false }

        let aesKey = headerData.subdata(in: 72..<104)
        let aesIv = headerData.subdata(in: 104..<120)
        let codeStolen = headerData.subdata(in: 120..<136)
        let encKeys: [UInt32] = (0..<4).compactMap { BinaryIO.readUInt32(headerData, at: 136 + $0 * 4) }

        if is64BitTarget && tlsAsOep && hasTlsCallback == 1, let firstTls = pe.tlsInfo?.callbacks.first, firstTls != 0 {
            guard let override = rebuildTlsCallbackInformation(
                pe: pe,
                firstTlsCallback: firstTls,
                originalEntryPoint: originalEntryPoint,
                headerXorKey: headerXorKey
            ) else { return false }
            tlsOepOverride = override
        }

        // Step 2: Payload
        log("Step 2 - Read, decode and process the payload data.", .information)
        let baseRva = tlsAsOep ? tlsOepRva : pe.addressOfEntryPoint
        let payloadSize = Int((payloadSizeRaw &+ 0x0F) & 0xFFFFFFF0)
        if payloadSize > 0 {
            log(" --> File has payload data!", .debug)
            guard let payloadOff = pe.fileOffset(fromRva: baseRva &- bindSectionOffset),
                  Int(payloadOff) + payloadSize <= pe.fileData.count
            else { return false }
            var payload = Data(pe.fileData[Int(payloadOff)..<(Int(payloadOff) + payloadSize)])
            xorKey = SteamCrypto.steamXor(&payload, size: payloadSize, initialKey: xorKey)
            if options.dumpPayloadToDisk {
                try? payload.write(to: URL(fileURLWithPath: pe.filePath + ".payload"))
                log(" --> Saved payload to disk!", .debug)
            }
        }

        // Step 3: SteamDRMP.dll
        log("Step 3 - Read, decode and dump the SteamDRMP.dll file.", .information)
        if drmpSize == 0 {
            log(" --> File does not contain a SteamDRMP.dll file.", .debug)
        } else {
            log(" --> File has SteamDRMP.dll file!", .debug)
            guard let drmpFileOff = pe.fileOffset(fromRva: baseRva &- bindSectionOffset &+ drmpOffset),
                  Int(drmpFileOff) + Int(drmpSize) <= pe.fileData.count
            else {
                log(" --> Error trying to decrypt the files SteamDRMP.dll data!", .error)
                return false
            }
            var drmpData = Data(pe.fileData[Int(drmpFileOff)..<(Int(drmpFileOff) + Int(drmpSize))])
            SteamCrypto.decryptSteamDrmp(&drmpData, size: Int(drmpSize), keys: encKeys)
            if options.dumpSteamDrmpToDisk {
                let baseDir = URL(fileURLWithPath: pe.filePath).deletingLastPathComponent()
                try? drmpData.write(to: baseDir.appendingPathComponent("SteamDRMP.dll"))
                log(" --> Saved SteamDRMP.dll to disk!", .debug)
            }
        }

        // Step 4: Remove .bind & locate code section
        log("Step 4 - Handle .bind section. Find code section.", .information)
        if !options.keepBindSection {
            if !pe.removeSection(named: ".bind") { return false }
            log(" --> .bind section was removed from the file.", .debug)
        } else {
            log(" --> .bind section was kept in the file.", .debug)
        }

        var overriddenCode: (Int, Data)?
        if (flags & DrmFlags.noEncryption) == DrmFlags.noEncryption {
            log("Step 5 - Read, decrypt and process code section.", .information)
            log(" --> Code section is not encrypted.", .debug)
        } else {
            guard let codeSecIdx = pe.ownerSectionIndex(forRva: codeSectionVA) else { return false }
            let codeSec = pe.sections[codeSecIdx]
            guard codeSec.pointerToRawData != 0, codeSec.sizeOfRawData != 0 else { return false }

            log("Step 5 - Read, decrypt and process code section.", .information)
            log(" --> \(codeSec.name) linked as main code section.", .debug)
            log(" --> \(codeSec.name) section is encrypted.", .debug)

            guard let secFileOff = pe.fileOffset(fromRva: codeSec.virtualAddress),
                  Int(secFileOff) + Int(codeSec.sizeOfRawData) <= pe.fileData.count
            else {
                log(" --> Error trying to decrypt the files code section data!", .error)
                return false
            }

            var encrypted = Data()
            encrypted.append(codeStolen)
            encrypted.append(pe.fileData[Int(secFileOff)..<(Int(secFileOff) + Int(codeSec.sizeOfRawData))])

            guard let decrypted = AESHelper.decryptSteamStubSection(data: encrypted, key: aesKey, iv: aesIv) else {
                log(" --> Error trying to decrypt the files code section data!", .error)
                return false
            }
            overriddenCode = (codeSecIdx, decrypted)
        }

        // Step 6: Rebuild and save
        log("Step 6 - Rebuild and save the unpacked file.", .information)
        pe.rebuildSections(realign: !options.dontRealignSections)

        let finalOEP = (is64BitTarget && hasTlsCallback == 1 && tlsOepOverride != 0)
            ? tlsOepOverride
            : originalEntryPoint

        let outData = pe.buildUnpackedData(
            entryPoint: finalOEP,
            zeroDosStub: options.zeroDosStubData,
            recalculateChecksum: options.recalculateFileChecksum,
            overriddenSection: overriddenCode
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

    private func rebuildTlsCallbackInformation(
        pe: PEFile,
        firstTlsCallback: UInt64,
        originalEntryPoint: UInt32,
        headerXorKey: UInt32
    ) -> UInt32? {
        guard let bindSec = pe.ownerSection(forRva: pe.rva(fromVa: firstTlsCallback)),
              bindSec.name.caseInsensitiveCompare(".bind") == .orderedSame,
              let tlsInfo = pe.tlsInfo,
              let callbacksFileOff = pe.fileOffset(fromRva: pe.rva(fromVa: tlsInfo.addressOfCallbacksVA)),
              let tlsSecIdx = pe.ownerSectionIndex(forRva: callbacksFileOff)
        else { return nil }

        let tlsSec = pe.sections[tlsSecIdx]
        let inSecOffset = Int(callbacksFileOff - tlsSec.pointerToRawData)
        guard inSecOffset >= 0, inSecOffset + 8 <= pe.sectionData[tlsSecIdx].count else { return nil }

        BinaryIO.writeUInt64(pe.imageBase &+ UInt64(originalEntryPoint), to: &pe.sectionData[tlsSecIdx], at: inSecOffset)

        guard let entryOff = pe.fileOffset(fromRva: pe.addressOfEntryPoint),
              Int(entryOff) < pe.fileData.count
        else { return nil }

        let end = min(Int(entryOff) + 0x100, pe.fileData.count)
        let slice = pe.fileData.subdata(in: Int(entryOff)..<end)
        guard let res = PatternScanner.find("48 81 EA ?? ?? ?? ?? 8B 12 81 F2", in: slice),
              let imm = BinaryIO.readInt32(slice, at: res + 0x0B)
        else { return nil }

        let key = UInt64(headerXorKey ^ UInt32(bitPattern: imm))
        let off = pe.imageBase &+ UInt64(pe.addressOfEntryPoint) &+ key
        return UInt32(truncatingIfNeeded: off &- pe.imageBase)
    }
}
