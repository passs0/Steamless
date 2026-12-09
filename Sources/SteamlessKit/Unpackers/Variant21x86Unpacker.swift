import Foundation

public struct Variant21x86Unpacker: SteamlessUnpacker {
    public let name = "SteamStub Variant 2.1 (x86)"
    public let description = "Unpacker for 32-bit SteamStub Variant 2.1."

    private enum DrmFlags {
        static let noEncryption: UInt32 = 0x01
    }

    public init() {}

    public func canProcessFile(_ pe: PEFile) -> Bool {
        guard !pe.is64Bit,
              let bindIdx = pe.sectionIndex(named: ".bind")
        else { return false }
        let bindData = pe.sectionData[bindIdx]
        return PatternScanner.find("53 51 52 56 57 55 8B EC 81 EC 00 10 00 00 C7", in: bindData) != nil
    }

    public func processFile(_ pe: PEFile, options: SteamlessOptions, log: (String, LogMessageType) -> Void) -> Bool {
        log("File is packed with SteamStub Variant 2.1!", .information)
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
        var structXorKey: UInt32 = 0
        for inst in instructions {
            if structOffset > 0 && structSize > 0 && structXorKey > 0 { break }
            switch inst.mnemonic {
            case .movMemImm:
                if structOffset == 0 {
                    structOffset = inst.immediate &- imageBase32
                } else {
                    structXorKey = inst.immediate
                }
            case .movRegImm:
                structSize = Int(inst.immediate) * 4
            default:
                break
            }
        }

        guard structOffset > 0, structSize > 0, structXorKey > 0,
              let hdrFileOff = pe.fileOffset(fromRva: structOffset),
              Int(hdrFileOff) + structSize <= pe.fileData.count
        else { return false }

        var headerData = Data(pe.fileData[Int(hdrFileOff)..<(Int(hdrFileOff) + structSize)])
        var xorKey = SteamCrypto.steamXor(&headerData, size: structSize, initialKey: structXorKey)

        let isD0 = (structSize / 4) == 0xD0
        let payloadVaOff = isD0 ? 32 : 36
        let payloadSizeOff = isD0 ? 36 : 40
        let drmpVaOff = isD0 ? 56 : 60
        let drmpSizeOff = isD0 ? 60 : 64
        let xteaKeysOff = isD0 ? 64 : 68

        guard let payloadVA = BinaryIO.readUInt32(headerData, at: payloadVaOff),
              let payloadSize = BinaryIO.readUInt32(headerData, at: payloadSizeOff),
              let drmpVaInPayloadOff = BinaryIO.readUInt32(headerData, at: drmpVaOff),
              let drmpSizeInPayloadOff = BinaryIO.readUInt32(headerData, at: drmpSizeOff),
              let xteaKeysInPayloadOff = BinaryIO.readUInt32(headerData, at: xteaKeysOff)
        else { return false }

        // Step 2: Payload
        log("Step 2 - Read, decode and process the payload data.", .information)
        guard let payloadFileOff = pe.fileOffset(fromRva: pe.rva(fromVa: UInt64(payloadVA))),
              Int(payloadFileOff) + Int(payloadSize) <= pe.fileData.count
        else { return false }

        var payloadData = Data(pe.fileData[Int(payloadFileOff)..<(Int(payloadFileOff) + Int(payloadSize))])
        xorKey = SteamCrypto.steamXor(&payloadData, size: Int(payloadSize), initialKey: xorKey)

        if options.dumpPayloadToDisk {
            try? payloadData.write(to: URL(fileURLWithPath: pe.filePath + ".payload"))
            log(" --> Saved payload to disk!", .debug)
        }

        // Step 3: SteamDRMP.dll
        log("Step 3 - Read, decode and dump the SteamDRMP.dll file.", .information)
        log(" --> File has SteamDRMP.dll file!", .debug)
        guard let drmpVA = BinaryIO.readUInt32(payloadData, at: Int(drmpVaInPayloadOff)),
              let drmpSize = BinaryIO.readUInt32(payloadData, at: Int(drmpSizeInPayloadOff)),
              let drmpFileOff = pe.fileOffset(fromRva: pe.rva(fromVa: UInt64(drmpVA))),
              Int(drmpFileOff) + Int(drmpSize) <= pe.fileData.count
        else {
            log(" --> Error trying to decrypt the files SteamDRMP.dll data!", .error)
            return false
        }

        var drmpData = Data(pe.fileData[Int(drmpFileOff)..<(Int(drmpFileOff) + Int(drmpSize))])
        let keyCount = (payloadData.count - Int(xteaKeysInPayloadOff)) / 4
        var xteaKeys: [UInt32] = []
        xteaKeys.reserveCapacity(keyCount)
        for i in 0..<keyCount {
            if let k = BinaryIO.readUInt32(payloadData, at: Int(xteaKeysInPayloadOff) + i * 4) {
                xteaKeys.append(k)
            }
        }
        SteamCrypto.decryptSteamDrmp(&drmpData, size: Int(drmpSize), keys: xteaKeys)

        if options.dumpSteamDrmpToDisk {
            let baseDir = URL(fileURLWithPath: pe.filePath).deletingLastPathComponent()
            try? drmpData.write(to: baseDir.appendingPathComponent("SteamDRMP.dll"))
            log(" --> Saved SteamDRMP.dll to disk!", .debug)
        }

        // Step 4: Scan SteamDRMP.dll offsets
        log("Step 4 - Scan, dump and pull needed offsets from within the SteamDRMP.dll file.", .information)
        var useFallback = false
        var drmpOffset = PatternScanner.find(
            "8B ?? ?? ?? ?? ?? 89 ?? ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? 89 ?? ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? 89 ?? ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? 89 ?? ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? 89 ?? ?? ?? ?? ?? 8D ?? ?? ?? ?? ?? 05",
            in: drmpData
        )
        if drmpOffset == nil {
            drmpOffset = PatternScanner.find(
                "8B ?? ?? ?? ?? ?? 89 ?? ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? 89 ?? ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? 89 ?? ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? 89 ?? ?? ?? ?? ?? 8B",
                in: drmpData
            )
            if drmpOffset == nil {
                drmpOffset = PatternScanner.find(
                    "8B ?? ?? ?? ?? ?? 89 ?? ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? A3 ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? A3 ?? ?? ?? ?? 8B ?? ?? ?? ?? ?? A3 ?? ?? ?? ?? 8B",
                    in: drmpData
                )
                if drmpOffset == nil { return false }
                useFallback = true
            }
        }

        guard let foundDrmpOff = drmpOffset, foundDrmpOff + 1024 <= drmpData.count else { return false }
        let block = drmpData.subdata(in: foundDrmpOff..<(foundDrmpOff + 1024))
        let offsets = options.useExperimentalFeatures
            ? parseDrmpOffsetsDynamic(block)
            : parseDrmpOffsetsStatic(block, fallback: useFallback)

        guard offsets.count == 8 else { return false }

        // Step 5: Remove .bind and decrypt code section
        log("Step 5 - Read, decrypt and process the main code section.", .information)
        var codeSecIdxOpt: Int?
        let codeVAInPayload = BinaryIO.readUInt32(payloadData, at: offsets[3]) ?? 0
        if let idx = pe.ownerSectionIndex(forRva: pe.rva(fromVa: UInt64(codeVAInPayload))) {
            codeSecIdxOpt = idx
        }

        if !options.keepBindSection {
            let bindIdx = pe.sectionIndex(named: ".bind")
            if !pe.removeSection(named: ".bind") { return false }
            if let bIdx = bindIdx, let cIdx = codeSecIdxOpt, bIdx < cIdx {
                codeSecIdxOpt = cIdx - 1
            }
            log(" --> .bind section was removed from the file.", .debug)
        } else {
            log(" --> .bind section was kept in the file.", .debug)
        }

        guard let codeSecIdx = codeSecIdxOpt else { return false }
        let mainSection = pe.sections[codeSecIdx]
        if offsets[3] != 0 && (mainSection.pointerToRawData == 0 || mainSection.sizeOfRawData == 0) {
            return false
        }
        log(" --> \(mainSection.name) linked as main code section.", .debug)

        let flags = BinaryIO.readUInt32(payloadData, at: offsets[0]) ?? 0
        var overriddenCode: (Int, Data)?
        if (flags & DrmFlags.noEncryption) == DrmFlags.noEncryption {
            log(" --> \(mainSection.name) section is not encrypted.", .debug)
        } else {
            log(" --> \(mainSection.name) section is encrypted.", .debug)
            let aesKey = payloadData.subdata(in: offsets[5]..<(offsets[5] + 32))
            let aesIv = payloadData.subdata(in: offsets[6]..<(offsets[6] + 16))
            let codeStolen = payloadData.subdata(in: offsets[7]..<(offsets[7] + 16))
            let encryptedSize = Int(BinaryIO.readUInt32(payloadData, at: offsets[4]) ?? 0)

            guard let secFileOff = pe.fileOffset(fromRva: mainSection.virtualAddress),
                  Int(secFileOff) + encryptedSize <= pe.fileData.count
            else {
                log(" --> Error trying to decrypt the files code section data!", .error)
                return false
            }

            var encrypted = Data()
            encrypted.append(codeStolen)
            encrypted.append(pe.fileData[Int(secFileOff)..<(Int(secFileOff) + encryptedSize)])

            guard let decrypted = AESHelper.decryptSteamStubSection(data: encrypted, key: aesKey, iv: aesIv) else {
                log(" --> Error trying to decrypt the files code section data!", .error)
                return false
            }

            var merged = pe.sectionData[codeSecIdx]
            let copyCount = min(encryptedSize, min(decrypted.count, merged.count))
            merged.replaceSubrange(0..<copyCount, with: decrypted.prefix(copyCount))
            overriddenCode = (codeSecIdx, merged)
        }

        // Step 6: Rebuild and save
        log("Step 6 - Rebuild and save the unpacked file.", .information)
        pe.rebuildSections(realign: !options.dontRealignSections)

        let originalEntryVA = BinaryIO.readUInt32(payloadData, at: offsets[2]) ?? 0
        let outData = pe.buildUnpackedData(
            entryPoint: pe.rva(fromVa: UInt64(originalEntryVA)),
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

    private func parseDrmpOffsetsStatic(_ data: Data, fallback: Bool) -> [Int] {
        let o0 = 2
        let o1 = 14
        let o2 = fallback ? 25 : 26
        let o3 = fallback ? 36 : 38
        let o4 = fallback ? 47 : 50
        let o5 = fallback ? 61 : 62
        let o6 = fallback ? 72 : 67

        var offsets: [Int] = [
            Int(BinaryIO.readInt32(data, at: o0) ?? 0),
            Int(BinaryIO.readInt32(data, at: o1) ?? 0),
            Int(BinaryIO.readInt32(data, at: o2) ?? 0),
            Int(BinaryIO.readInt32(data, at: o3) ?? 0),
            Int(BinaryIO.readInt32(data, at: o4) ?? 0),
            Int(BinaryIO.readInt32(data, at: o5) ?? 0)
        ]
        let ivOff = Int(BinaryIO.readInt32(data, at: o6) ?? 0)
        offsets.append(ivOff)
        offsets.append(ivOff + 16)
        return offsets
    }

    private func parseDrmpOffsetsDynamic(_ data: Data) -> [Int] {
        let insts = X86Decoder.decode(data, maxBytes: data.count)
        var offsets: [Int] = []
        var skipMov = false

        for inst in insts {
            if offsets.count >= 8 { break }
            switch inst.mnemonic {
            case .movRegMem where !skipMov:
                offsets.append(Int(inst.displacement))
            case .leaRegMem:
                offsets.append(Int(inst.displacement))
                offsets.append(Int(inst.displacement) + 16)
                skipMov = true
            case .addRegImm:
                offsets.append(Int(bitPattern: UInt(inst.immediate)))
            default:
                break
            }
        }
        return offsets
    }
}
