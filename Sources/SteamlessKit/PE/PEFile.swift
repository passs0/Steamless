import Foundation

/// Unified 32-bit (PE32) and 64-bit (PE32+) Portable Executable parser and rebuilder.
public final class PEFile {
    public let filePath: String
    public private(set) var fileData: Data = Data()

    public private(set) var is64Bit: Bool = false
    public private(set) var dosHeaderBytes: Data = Data()
    public var dosStubData: Data = Data()
    public private(set) var ntHeadersOffset: Int = 0
    public private(set) var ntHeadersBytes: Data = Data()

    // Cached header fields
    public private(set) var machine: UInt16 = 0
    public var numberOfSections: UInt16 {
        get { BinaryIO.readUInt16(ntHeadersBytes, at: 6) ?? 0 }
        set { BinaryIO.writeUInt16(newValue, to: &ntHeadersBytes, at: 6) }
    }
    public private(set) var sizeOfOptionalHeader: UInt16 = 0

    private var optionalHeaderOffsetInNt: Int { 24 }

    public var addressOfEntryPoint: UInt32 {
        get { BinaryIO.readUInt32(ntHeadersBytes, at: optionalHeaderOffsetInNt + 16) ?? 0 }
        set { BinaryIO.writeUInt32(newValue, to: &ntHeadersBytes, at: optionalHeaderOffsetInNt + 16) }
    }

    public var baseOfCode: UInt32 {
        BinaryIO.readUInt32(ntHeadersBytes, at: optionalHeaderOffsetInNt + 20) ?? 0
    }

    public var imageBase: UInt64 {
        if is64Bit {
            return BinaryIO.readUInt64(ntHeadersBytes, at: optionalHeaderOffsetInNt + 24) ?? 0
        } else {
            return UInt64(BinaryIO.readUInt32(ntHeadersBytes, at: optionalHeaderOffsetInNt + 28) ?? 0)
        }
    }

    public var sectionAlignment: UInt32 {
        BinaryIO.readUInt32(ntHeadersBytes, at: optionalHeaderOffsetInNt + 32) ?? 0x1000
    }

    public var fileAlignment: UInt32 {
        BinaryIO.readUInt32(ntHeadersBytes, at: optionalHeaderOffsetInNt + 36) ?? 0x200
    }

    public var sizeOfImage: UInt32 {
        get { BinaryIO.readUInt32(ntHeadersBytes, at: optionalHeaderOffsetInNt + 56) ?? 0 }
        set { BinaryIO.writeUInt32(newValue, to: &ntHeadersBytes, at: optionalHeaderOffsetInNt + 56) }
    }

    public var checkSum: UInt32 {
        get { BinaryIO.readUInt32(ntHeadersBytes, at: optionalHeaderOffsetInNt + 64) ?? 0 }
        set { BinaryIO.writeUInt32(newValue, to: &ntHeadersBytes, at: optionalHeaderOffsetInNt + 64) }
    }

    public var sections: [PESectionHeader] = []
    public var sectionData: [Data] = []
    public var overlayData: Data?
    public var tlsInfo: PETlsInfo?

    public init(filePath: String) {
        self.filePath = filePath
    }

    public func parse() -> Bool {
        guard let raw = try? Data(contentsOf: URL(fileURLWithPath: filePath)) else {
            return false
        }
        return parse(data: raw)
    }

    public func parse(data raw: Data) -> Bool {
        self.fileData = raw
        self.sections = []
        self.sectionData = []
        self.overlayData = nil
        self.tlsInfo = nil
        self.dosStubData = Data()

        // Validate DOS header ("MZ")
        guard raw.count >= 64,
              BinaryIO.readUInt16(raw, at: 0) == 0x5A4D,
              let eLfanew = BinaryIO.readUInt32(raw, at: 60)
        else {
            return false
        }

        let ntOffset = Int(eLfanew)
        guard ntOffset >= 64, ntOffset + 24 <= raw.count else { return false }

        // Validate PE signature ("PE\0\0")
        guard BinaryIO.readUInt32(raw, at: ntOffset) == 0x00004550 else {
            return false
        }

        self.dosHeaderBytes = Data(raw[0..<64])
        if ntOffset > 64 {
            self.dosStubData = Data(raw[64..<ntOffset])
        }

        self.ntHeadersOffset = ntOffset
        self.machine = BinaryIO.readUInt16(raw, at: ntOffset + 4) ?? 0
        let secCount = Int(BinaryIO.readUInt16(raw, at: ntOffset + 6) ?? 0)
        self.sizeOfOptionalHeader = BinaryIO.readUInt16(raw, at: ntOffset + 20) ?? 0

        let ntTotalSize = 24 + Int(self.sizeOfOptionalHeader)
        guard ntOffset + ntTotalSize <= raw.count, self.sizeOfOptionalHeader >= 96 else {
            return false
        }

        self.ntHeadersBytes = Data(raw[ntOffset..<(ntOffset + ntTotalSize)])

        let optMagic = BinaryIO.readUInt16(self.ntHeadersBytes, at: 24) ?? 0
        if optMagic == 0x020B {
            self.is64Bit = true
        } else if optMagic == 0x010B {
            self.is64Bit = false
        } else {
            return false
        }

        // Parse section headers
        let sectionTableOffset = ntOffset + ntTotalSize
        guard sectionTableOffset + secCount * PESectionHeader.byteSize <= raw.count else {
            return false
        }

        let fAlign = max(self.fileAlignment, 1)
        for i in 0..<secCount {
            let off = sectionTableOffset + i * PESectionHeader.byteSize
            guard let sec = PESectionHeader(data: raw, offset: off) else {
                return false
            }
            self.sections.append(sec)

            let rawStart = Int(sec.pointerToRawData)
            let rawSize = Int(sec.sizeOfRawData)
            let alignedSize = Int(Self.align(UInt32(rawSize), to: fAlign))
            var secBytes = Data(count: max(alignedSize, rawSize))
            if rawSize > 0, rawStart < raw.count {
                let copyLen = min(rawSize, raw.count - rawStart)
                secBytes.replaceSubrange(0..<copyLen, with: raw[rawStart..<(rawStart + copyLen)])
            }
            self.sectionData.append(secBytes)
        }

        // Overlay data (if any after last section)
        if let last = self.sections.last {
            let endOfSections = Int(last.pointerToRawData) + Int(last.sizeOfRawData)
            if endOfSections < raw.count && endOfSections >= 0 {
                self.overlayData = Data(raw[endOfSections..<raw.count])
            }
        }

        // Parse TLS directory if present
        parseTlsDirectory()

        return true
    }

    private func parseTlsDirectory() {
        let tlsEntryOffset = optionalHeaderOffsetInNt + (is64Bit ? 184 : 168)
        guard tlsEntryOffset + 8 <= ntHeadersBytes.count,
              let tlsRva = BinaryIO.readUInt32(ntHeadersBytes, at: tlsEntryOffset),
              tlsRva != 0,
              let tlsFileOffset = fileOffset(fromRva: tlsRva)
        else {
            return
        }

        let callbacksVAOffset = is64Bit ? 24 : 12
        guard let callbacksVA: UInt64 = is64Bit
            ? BinaryIO.readUInt64(fileData, at: Int(tlsFileOffset) + callbacksVAOffset)
            : BinaryIO.readUInt32(fileData, at: Int(tlsFileOffset) + callbacksVAOffset).map(UInt64.init),
            callbacksVA != 0
        else {
            return
        }

        let callbacksRva = rva(fromVa: callbacksVA)
        guard let callbacksFileOff = fileOffset(fromRva: callbacksRva) else { return }

        var list: [UInt64] = []
        let step = is64Bit ? 8 : 4
        var idx = 0
        while true {
            let pos = Int(callbacksFileOff) + idx * step
            let cb: UInt64? = is64Bit
                ? BinaryIO.readUInt64(fileData, at: pos)
                : BinaryIO.readUInt32(fileData, at: pos).map(UInt64.init)
            guard let val = cb, val != 0 else { break }
            list.append(val)
            idx += 1
        }
        self.tlsInfo = PETlsInfo(addressOfCallbacksVA: callbacksVA, callbacks: list)
    }

    // MARK: - Section & Address Helpers

    public func hasSection(_ name: String) -> Bool {
        sections.contains { $0.name.caseInsensitiveCompare(name) == .orderedSame }
    }

    public func section(named name: String) -> PESectionHeader? {
        sections.first { $0.name.caseInsensitiveCompare(name) == .orderedSame }
    }

    public func sectionIndex(named name: String) -> Int? {
        sections.firstIndex { $0.name.caseInsensitiveCompare(name) == .orderedSame }
    }

    public func ownerSection(forRva rva: UInt32) -> PESectionHeader? {
        for s in sections {
            let size = s.virtualSize == 0 ? s.sizeOfRawData : s.virtualSize
            if rva >= s.virtualAddress && rva < s.virtualAddress &+ size {
                return s
            }
        }
        return nil
    }

    public func ownerSectionIndex(forRva rva: UInt32) -> Int? {
        for (i, s) in sections.enumerated() {
            let size = s.virtualSize == 0 ? s.sizeOfRawData : s.virtualSize
            if rva >= s.virtualAddress && rva < s.virtualAddress &+ size {
                return i
            }
        }
        return nil
    }

    @discardableResult
    public func removeSection(named name: String) -> Bool {
        guard let idx = sectionIndex(named: name) else { return false }
        sections.remove(at: idx)
        sectionData.remove(at: idx)
        numberOfSections = UInt16(sections.count)
        return true
    }

    public func rva(fromVa va: UInt64) -> UInt32 {
        UInt32(truncatingIfNeeded: va &- imageBase)
    }

    public func fileOffset(fromRva rva: UInt32) -> UInt32? {
        guard let sec = ownerSection(forRva: rva) else { return nil }
        return rva &- (sec.virtualAddress &- sec.pointerToRawData)
    }

    public static func align(_ value: UInt32, to alignment: UInt32) -> UInt32 {
        guard alignment > 0 else { return value }
        return ((value &+ alignment &- 1) / alignment) * alignment
    }

    public func rebuildSections(realign: Bool = true) {
        let sAlign = sectionAlignment
        let fAlign = fileAlignment
        for i in sections.indices {
            if realign {
                sections[i].virtualAddress = Self.align(sections[i].virtualAddress, to: sAlign)
                sections[i].virtualSize = Self.align(sections[i].virtualSize, to: sAlign)
                sections[i].pointerToRawData = Self.align(sections[i].pointerToRawData, to: fAlign)
                sections[i].sizeOfRawData = Self.align(sections[i].sizeOfRawData, to: fAlign)
            }
            sections[i].syncRawBytes()
        }
        if let last = sections.last {
            sizeOfImage = Self.align(last.virtualAddress &+ last.virtualSize, to: sAlign)
        }
    }

    /// Reconstructs the PE binary and writes it to `outputPath`.
    public func buildUnpackedData(
        entryPoint: UInt32,
        zeroDosStub: Bool,
        recalculateChecksum: Bool,
        overriddenSection: (index: Int, data: Data)? = nil
    ) -> Data {
        var out = Data()
        out.append(dosHeaderBytes)

        if !dosStubData.isEmpty {
            if zeroDosStub {
                out.append(Data(count: dosStubData.count))
            } else {
                out.append(dosStubData)
            }
        }

        // Update entry point, checksum, and SizeOfImage in NT headers
        addressOfEntryPoint = entryPoint
        checkSum = 0
        if let last = sections.last {
            sizeOfImage = Self.align(last.virtualAddress &+ last.virtualSize, to: sectionAlignment)
        }
        out.append(ntHeadersBytes)

        // Reserve space for section headers
        let sectionTableStart = out.count
        let sectionTableBytes = sections.count * PESectionHeader.byteSize
        out.append(Data(count: sectionTableBytes))

        // Write section headers and section data at their respective PointerToRawData
        for (i, var sec) in sections.enumerated() {
            sec.syncRawBytes()
            let hdrPos = sectionTableStart + i * PESectionHeader.byteSize
            out.replaceSubrange(hdrPos..<(hdrPos + PESectionHeader.byteSize), with: sec.rawBytes)

            let payload = (overriddenSection?.index == i) ? overriddenSection!.data : sectionData[i]
            let rawOff = Int(sec.pointerToRawData)
            if rawOff > out.count {
                out.append(Data(count: rawOff - out.count))
            }
            let endOff = rawOff + payload.count
            if endOff > out.count {
                out.append(Data(count: endOff - out.count))
            }
            out.replaceSubrange(rawOff..<endOff, with: payload)
        }

        if let overlay = overlayData, !overlay.isEmpty {
            out.append(overlay)
        }

        if recalculateChecksum {
            _ = PEChecksum.updateInPlace(&out)
        }

        return out
    }
}
