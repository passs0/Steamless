import Foundation

public struct Variant31Unpacker: SteamlessUnpacker {
    public let is64BitTarget: Bool
    public var name: String {
        is64BitTarget ? "SteamStub Variant 3.1 (x64)" : "SteamStub Variant 3.1 (x86)"
    }
    public var description: String {
        is64BitTarget ? "Unpacker for 64-bit SteamStub Variant 3.1." : "Unpacker for 32-bit SteamStub Variant 3.1."
    }

    private enum DrmFlags {
        static let noEncryption: UInt32 = 0x04
    }

    public init(is64BitTarget: Bool) {
        self.is64BitTarget = is64BitTarget
    }

    public func canProcessFile(_ pe: PEFile) -> Bool {
        guard pe.is64Bit == is64BitTarget,
              let bindIdx = pe.sectionIndex(named: ".bind")
        else { return false }

        if is64BitTarget {
            let bind = pe.sectionData[bindIdx].prefix(0x3000)
            guard PatternScanner.find("E8 00 00 00 00 50 53 51 52 56 57 55 41 50", in: bind) != nil else {
                return false
            }
            var off = PatternScanner.find("48 8D 91 ?? ?? ?? ?? 48", in: bind)
                ?? PatternScanner.find("48 8D 91 ?? ?? ?? ?? 41", in: bind)
            if off == nil, let found312 = PatternScanner.find("48 C7 84 24 ?? ?? ?? ?? ?? ?? ?? ?? 48", in: bind) {
                off = found312 + 5
            }
            guard let found = off, let val = BinaryIO.readInt32(bind, at: found + 3) else {
                return false
            }
            return abs(val) == 0xF0
        } else {
            let bind = pe.sectionData[bindIdx]
            guard PatternScanner.find("E8 00 00 00 00 50 53 51 52 56 57 55 8B 44 24 1C 2D 05 00 00 00 8B CC 83 E4 F0 51 51 51 50", in: bind) != nil else {
                return false
            }
            let patterns: [(String, Int)] = [
                ("55 8B EC 81 EC ?? ?? ?? ?? 53 ?? ?? ?? ?? ?? 68", 0x10),
                ("55 8B EC 81 EC ?? ?? ?? ?? 53 ?? ?? ?? ?? ?? 8D 83", 0x16),
                ("55 8B EC 81 EC ?? ?? ?? ?? 56 ?? ?? ?? ?? ?? ?? ?? ?? ?? ?? 8D", 0x10)
            ]
            for (pat, delta) in patterns {
                if let off = PatternScanner.find(pat, in: bind),
                   let headerSize = BinaryIO.readInt32(bind, at: off + delta) {
                    return headerSize == 0xF0
                }
            }
            return false
        }
    }

    public func processFile(_ pe: PEFile, options: SteamlessOptions, log: (String, LogMessageType) -> Void) -> Bool {
        log(is64BitTarget ? "File is packed with SteamStub Variant 3.1 (x64)!" : "File is packed with SteamStub Variant 3.1!", .information)
        log("Step 1 - Read, decode and validate the SteamStub DRM header.", .information)

        let headerSize = 0xF0
        guard let entryFileOff = pe.fileOffset(fromRva: pe.addressOfEntryPoint),
              Int(entryFileOff) >= headerSize
        else { return false }

        var headerData = Data(pe.fileData[(Int(entryFileOff) - headerSize)..<Int(entryFileOff)])
        var xorKey = SteamCrypto.steamXor(&headerData, size: headerSize)
        var tlsAsOep = false
        var tlsOepRva: UInt32 = 0

        if BinaryIO.readUInt32(headerData, at: 4) != 0xC0DEC0DF {
            guard let firstTls = pe.tlsInfo?.callbacks.first else { return false }
            let rva = pe.rva(fromVa: firstTls)
            guard let tlsOff = pe.fileOffset(fromRva: rva), Int(tlsOff) >= headerSize else { return false }
            headerData = Data(pe.fileData[(Int(tlsOff) - headerSize)..<Int(tlsOff)])
            xorKey = SteamCrypto.steamXor(&headerData, size: headerSize)
            guard BinaryIO.readUInt32(headerData, at: 4) == 0xC0DEC0DF else { return false }
            tlsAsOep = true
            tlsOepRva = rva
        }

        // Parse SteamStubVar31Header fields
        guard let bindSectionOffset = BinaryIO.readUInt32(headerData, at: 24),
              let originalEntryPoint = BinaryIO.readUInt64(headerData, at: 32),
              let payloadSizeRaw = BinaryIO.readUInt32(headerData, at: 44),
              let drmpOffset = BinaryIO.readUInt32(headerData, at: 48),
              let drmpSize = BinaryIO.readUInt32(headerData, at: 52),
              let flags = BinaryIO.readUInt32(headerData, at: 60),
              let codeSectionVA = BinaryIO.readUInt64(headerData, at: 72)
        else { return false }

        let aesKey = headerData.subdata(in: 88..<120)
        let aesIv = headerData.subdata(in: 120..<136)
        let codeStolen = headerData.subdata(in: 136..<152)
        let encKeys: [UInt32] = (0..<4).compactMap { BinaryIO.readUInt32(headerData, at: 152 + $0 * 4) }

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
            guard let codeSecIdx = pe.ownerSectionIndex(forRva: UInt32(truncatingIfNeeded: codeSectionVA)) else { return false }
            let codeSec = pe.sections[codeSecIdx]

            log("Step 5 - Read, decrypt and process code section.", .information)
            log(" --> \(codeSec.name) linked as main code section.", .debug)
            log(" --> \(codeSec.name) section is encrypted.", .debug)

            if codeSec.sizeOfRawData == 0 {
                log(" --> \(codeSec.name) section is empty; skipping decryption.", .debug)
                overriddenCode = (codeSecIdx, Data())
            } else {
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
        }

        // Step 6: Rebuild and save
        log("Step 6 - Rebuild and save the unpacked file.", .information)
        pe.rebuildSections(realign: !options.dontRealignSections)

        let outData = pe.buildUnpackedData(
            entryPoint: UInt32(truncatingIfNeeded: originalEntryPoint),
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
}
