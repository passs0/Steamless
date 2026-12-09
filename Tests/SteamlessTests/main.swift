import CommonCrypto
import Foundation
import SteamlessKit

private var passed = 0
private var failed = 0

@MainActor
private func check(_ condition: Bool, _ label: String, file: String = #file, line: Int = #line) {
    if condition {
        passed += 1
        print("PASS: \(label)")
    } else {
        failed += 1
        print("FAIL: \(label) (\(file):\(line))")
    }
}

private func buildSyntheticPE(is64Bit: Bool, sections: [String], oepRva: UInt32, bindEntryRva: UInt32) -> Data {
    var pe = Data(count: 0x800)
    BinaryIO.writeUInt16(0x5A4D, to: &pe, at: 0)
    BinaryIO.writeUInt32(0x80, to: &pe, at: 60)

    let nt = 0x80
    BinaryIO.writeUInt32(0x00004550, to: &pe, at: nt)
    BinaryIO.writeUInt16(is64Bit ? 0x8664 : 0x014C, to: &pe, at: nt + 4)
    BinaryIO.writeUInt16(UInt16(sections.count), to: &pe, at: nt + 6)
    let optSize: UInt16 = is64Bit ? 0xF0 : 0xE0
    BinaryIO.writeUInt16(optSize, to: &pe, at: nt + 20)

    let opt = nt + 24
    BinaryIO.writeUInt16(is64Bit ? 0x020B : 0x010B, to: &pe, at: opt)
    BinaryIO.writeUInt32(bindEntryRva, to: &pe, at: opt + 16)
    BinaryIO.writeUInt32(oepRva, to: &pe, at: opt + 20)
    if is64Bit {
        BinaryIO.writeUInt64(0x140000000, to: &pe, at: opt + 24)
    } else {
        BinaryIO.writeUInt32(0x00400000, to: &pe, at: opt + 28)
    }
    BinaryIO.writeUInt32(0x1000, to: &pe, at: opt + 32)
    BinaryIO.writeUInt32(0x200, to: &pe, at: opt + 36)
    BinaryIO.writeUInt32(0x3000, to: &pe, at: opt + 56)
    BinaryIO.writeUInt32(0x200, to: &pe, at: opt + 60)

    let secTable = opt + Int(optSize)
    for (i, name) in sections.enumerated() {
        let off = secTable + i * 40
        let nameBytes = Array(name.utf8.prefix(8))
        pe.replaceSubrange(off..<(off + nameBytes.count), with: nameBytes)
        let va = UInt32((i + 1) * 0x1000)
        let rawOff = UInt32(0x200 + i * 0x200)
        BinaryIO.writeUInt32(0x200, to: &pe, at: off + 8)
        BinaryIO.writeUInt32(va, to: &pe, at: off + 12)
        BinaryIO.writeUInt32(0x200, to: &pe, at: off + 16)
        BinaryIO.writeUInt32(rawOff, to: &pe, at: off + 20)
    }

    return pe
}

// 1. PatternScanner
do {
    let data = Data([0x90, 0x60, 0x81, 0xEC, 0x00, 0x10, 0x00, 0x00, 0xBE, 0x12, 0x34, 0x56, 0x78, 0xB9, 0x6A])
    check(PatternScanner.find("60 81 EC 00 10 00 00 BE ?? ?? ?? ?? B9 6A", in: data) == 1, "PatternScanner wildcard match")
    check(PatternScanner.find("FF FF FF", in: data) == nil, "PatternScanner non-match")
}

// 2. SteamXor
do {
    let plain: [UInt32] = [0x11223344, 0xAABBCCDD, 0xCAFEBABE]
    let initKey: UInt32 = 0xDEADBEEF
    var encoded = Data()
    encoded.append(contentsOf: BinaryIO.uint32Bytes(initKey))
    var k = initKey
    for word in plain {
        let enc = word ^ k
        encoded.append(contentsOf: BinaryIO.uint32Bytes(enc))
        k = enc
    }
    let finalKey = SteamCrypto.steamXor(&encoded)
    check(
        finalKey == k &&
        BinaryIO.readUInt32(encoded, at: 4) == plain[0] &&
        BinaryIO.readUInt32(encoded, at: 8) == plain[1] &&
        BinaryIO.readUInt32(encoded, at: 12) == plain[2],
        "SteamXor rolling decode"
    )
}

// 3. XTEA SteamDRMP
do {
    let keys: [UInt32] = [0x01234567, 0x89ABCDEF, 0xFEDCBA98, 0x76543210]
    let p1: UInt32 = 0x4D5A9000
    let p2: UInt32 = 0x00000003
    var x1 = p1 ^ 0x55555555
    var x2 = p2 ^ 0x55555555
    let delta: UInt32 = 0x9E3779B9
    var sum: UInt32 = 0
    for _ in 0..<32 {
        x1 = x1 &+ ((((x2 << 4) ^ (x2 >> 5)) &+ x2) ^ (sum &+ keys[Int(sum & 3)]))
        sum = sum &+ delta
        x2 = x2 &+ ((((x1 << 4) ^ (x1 >> 5)) &+ x1) ^ (sum &+ keys[Int((sum >> 11) & 3)]))
    }
    var buf = Data()
    buf.append(contentsOf: BinaryIO.uint32Bytes(x1))
    buf.append(contentsOf: BinaryIO.uint32Bytes(x2))
    SteamCrypto.decryptSteamDrmp(&buf, keys: keys)
    check(BinaryIO.readUInt32(buf, at: 0) == p1 && BinaryIO.readUInt32(buf, at: 4) == p2, "XTEA SteamDRMP decrypt")
}

// 4. AESHelper
do {
    let key = Data((0..<32).map { UInt8($0) })
    let derivedIV = Data((0..<16).map { UInt8($0 + 0x10) })
    let plain = Data((0..<64).map { UInt8($0 ^ 0xA5) })
    let storedIV = AESHelper.cryptECB(data: derivedIV, key: key, operation: CCOperation(kCCEncrypt))!
    let cipher = AESHelper.cryptCBC(data: plain, key: key, iv: derivedIV, operation: CCOperation(kCCEncrypt))!
    let decrypted = AESHelper.decryptSteamStubSection(data: cipher, key: key, iv: storedIV)
    check(decrypted == plain, "AESHelper ECB-IV + CBC decrypt")
}

// 5. X86Decoder
do {
    let bytes: [UInt8] = [
        0x53, 0x51, 0x52, 0x56, 0x57, 0x55,
        0x8B, 0xEC,
        0x81, 0xEC, 0x00, 0x10, 0x00, 0x00,
        0xBE, 0x00, 0x50, 0x40, 0x00,
        0xB9, 0xD6, 0x00, 0x00, 0x00
    ]
    let movImms = X86Decoder.decode(Data(bytes)).filter { $0.mnemonic == .movRegImm }
    check(movImms.count == 2 && movImms[0].immediate == 0x00405000 && movImms[1].immediate == 0xD6, "X86Decoder Variant 2.0 prologue")
}

// 6. End-to-end Variant 1.0 x86
do {
    var data = buildSyntheticPE(is64Bit: false, sections: [".text", ".bind"], oepRva: 0x1000, bindEntryRva: 0x2000)
    let stub: [UInt8] = [
        0x60, 0x81, 0xEC, 0x00, 0x10, 0x00, 0x00,
        0xBE, 0x20, 0x20, 0x40, 0x00,
        0xB9, 0x6A, 0x00, 0x00, 0x00,
        0x61, 0xB8, 0x00, 0x10, 0x40, 0x00, 0xFF, 0xE0
    ]
    data.replaceSubrange(0x400..<(0x400 + stub.count), with: stub)
    var hdr = Data(count: 0x6A * 4)
    BinaryIO.writeUInt32(0x00402000, to: &hdr, at: 8)
    for i in 0..<hdr.count { hdr[i] ^= UInt8(truncatingIfNeeded: i &* i) }
    data.replaceSubrange(0x420..<(0x420 + hdr.count), with: hdr)

    let inPath = FileManager.default.temporaryDirectory.appendingPathComponent("test_v10_\(UUID().uuidString).exe").path
    let outPath = inPath + ".unpacked.exe"
    defer {
        try? FileManager.default.removeItem(atPath: inPath)
        try? FileManager.default.removeItem(atPath: outPath)
    }
    try data.write(to: URL(fileURLWithPath: inPath))
    var opts = SteamlessOptions()
    opts.recalculateFileChecksum = true
    let result = SteamlessEngine().unpack(filePath: inPath, options: opts) { _ in }
    let unpacked = PEFile(filePath: outPath)
    check(
        result.success &&
        result.unpackerName == "SteamStub Variant 1.0 (x86)" &&
        unpacked.parse() &&
        unpacked.addressOfEntryPoint == 0x1000 &&
        !unpacked.hasSection(".bind") &&
        PEChecksum.calculate(data: unpacked.fileData) == unpacked.checkSum,
        "End-to-end Variant 1.0 x86 unpack + PEChecksum"
    )
}

// 7. End-to-end Variant 3.1 x64
do {
    var data = buildSyntheticPE(is64Bit: true, sections: [".text", ".bind"], oepRva: 0x1000, bindEntryRva: 0x2100)
    let plainText = Data((0..<512).map { UInt8(($0 * 7 + 3) & 0xFF) })
    let aesKey = Data((0..<32).map { UInt8($0 + 1) })
    let derivedIV = Data((0..<16).map { UInt8($0 + 0x20) })
    let storedIV = AESHelper.cryptECB(data: derivedIV, key: aesKey, operation: CCOperation(kCCEncrypt))!
    let encryptedText = AESHelper.cryptCBC(data: plainText, key: aesKey, iv: derivedIV, operation: CCOperation(kCCEncrypt))!

    let stolen = encryptedText.prefix(16)
    var onDiskText = Data(count: 512)
    onDiskText.replaceSubrange(0..<496, with: encryptedText.dropFirst(16))
    data.replaceSubrange(0x200..<0x400, with: onDiskText)

    var hdr = Data(count: 0xF0)
    let xorKey: UInt32 = 0x12345678
    BinaryIO.writeUInt32(xorKey, to: &hdr, at: 0)
    BinaryIO.writeUInt32(0xC0DEC0DF, to: &hdr, at: 4)
    BinaryIO.writeUInt64(0x140000000, to: &hdr, at: 8)
    BinaryIO.writeUInt64(0x2100, to: &hdr, at: 16)
    BinaryIO.writeUInt32(0x100, to: &hdr, at: 24)
    BinaryIO.writeUInt64(0x1000, to: &hdr, at: 32)
    BinaryIO.writeUInt32(0, to: &hdr, at: 44)
    BinaryIO.writeUInt32(0, to: &hdr, at: 52)
    BinaryIO.writeUInt32(0, to: &hdr, at: 60)
    BinaryIO.writeUInt64(0x1000, to: &hdr, at: 72)
    hdr.replaceSubrange(88..<120, with: aesKey)
    hdr.replaceSubrange(120..<136, with: storedIV)
    hdr.replaceSubrange(136..<152, with: stolen)

    var encHdr = Data(count: 0xF0)
    BinaryIO.writeUInt32(xorKey, to: &encHdr, at: 0)
    var prev = xorKey
    var off = 4
    while off < 0xF0 {
        let p = BinaryIO.readUInt32(hdr, at: off)!
        let c = p ^ prev
        BinaryIO.writeUInt32(c, to: &encHdr, at: off)
        prev = c
        off += 4
    }
    data.replaceSubrange(0x410..<0x500, with: encHdr)

    let sig31: [UInt8] = [
        0xE8, 0x00, 0x00, 0x00, 0x00, 0x50, 0x53, 0x51, 0x52, 0x56, 0x57, 0x55, 0x41, 0x50,
        0x48, 0x8D, 0x91, 0x10, 0xFF, 0xFF, 0xFF, 0x41
    ]
    data.replaceSubrange(0x500..<(0x500 + sig31.count), with: sig31)

    let inPath = FileManager.default.temporaryDirectory.appendingPathComponent("test_v31x64_\(UUID().uuidString).exe").path
    let outPath = inPath + ".unpacked.exe"
    defer {
        try? FileManager.default.removeItem(atPath: inPath)
        try? FileManager.default.removeItem(atPath: outPath)
    }
    try data.write(to: URL(fileURLWithPath: inPath))
    let result = SteamlessEngine().unpack(filePath: inPath) { _ in }
    let unpacked = PEFile(filePath: outPath)
    check(
        result.success &&
        result.unpackerName == "SteamStub Variant 3.1 (x64)" &&
        unpacked.parse() &&
        unpacked.addressOfEntryPoint == 0x1000 &&
        !unpacked.hasSection(".bind") &&
        unpacked.sectionData[0].prefix(512) == plainText,
        "End-to-end Variant 3.1 x64 AES unpack"
    )
}

print("\nSummary: \(passed) passed, \(failed) failed")
exit(failed == 0 ? 0 : 1)
