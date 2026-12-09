import Foundation

/// Cleanroom minimal x86-32 instruction decoder used by Variant 2.0 and 2.1 unpackers
/// to locate stub header pointers, sizes, XOR keys, and dynamic DRMP offsets.
public enum X86Decoder {
    public enum Mnemonic: Equatable, Sendable {
        case movRegImm
        case movMemImm
        case movRegMem
        case leaRegMem
        case addRegImm
        case other
    }

    public struct Instruction: Sendable {
        public let offset: Int
        public let length: Int
        public let mnemonic: Mnemonic
        public let immediate: UInt32
        public let displacement: Int32
    }

    /// Decodes x86-32 instructions from `data` up to `maxBytes` (or `data.count`).
    public static func decode(_ data: Data, maxBytes: Int = 4096) -> [Instruction] {
        let limit = min(data.count, maxBytes)
        var result: [Instruction] = []
        var pc = 0

        while pc < limit {
            guard let inst = decodeOne(data, at: pc, limit: limit) else {
                break
            }
            result.append(inst)
            pc += inst.length
        }

        return result
    }

    private static func decodeOne(_ data: Data, at start: Int, limit: Int) -> Instruction? {
        var pc = start
        var operandSize16 = false

        // Consume legacy prefixes
        while pc < limit {
            let b = data[pc]
            switch b {
            case 0x66:
                operandSize16 = true
                pc += 1
            case 0x67, 0xF0, 0xF2, 0xF3, 0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65:
                pc += 1
            default:
                break
            }
            if b != 0x66 && b != 0x67 && b != 0xF0 && b != 0xF2 && b != 0xF3
                && b != 0x26 && b != 0x2E && b != 0x36 && b != 0x3E && b != 0x64 && b != 0x65 {
                break
            }
        }

        guard pc < limit else { return nil }
        let op = data[pc]
        pc += 1
        let imm32Size = operandSize16 ? 2 : 4

        switch op {
        // 1-byte instructions: push/pop reg, pushad/popad, nop, ret, leave, cdq, etc.
        case 0x40...0x5F, 0x60, 0x61, 0x90, 0x98, 0x99, 0x9C, 0x9D, 0xC3, 0xC9, 0xCC, 0xF4, 0xFC, 0xFD:
            return Instruction(offset: start, length: pc - start, mnemonic: .other, immediate: 0, displacement: 0)

        // 2-byte instructions: push imm8, jcc rel8, jmp rel8, ret imm16
        case 0x6A, 0x70...0x7F, 0xE0...0xE3, 0xEB:
            guard pc + 1 <= limit else { return nil }
            return Instruction(offset: start, length: pc + 1 - start, mnemonic: .other, immediate: 0, displacement: 0)

        case 0xC2: // ret imm16
            guard pc + 2 <= limit else { return nil }
            return Instruction(offset: start, length: pc + 2 - start, mnemonic: .other, immediate: 0, displacement: 0)

        // push imm32, call rel32, jmp rel32
        case 0x68, 0xE8, 0xE9:
            guard pc + imm32Size <= limit else { return nil }
            return Instruction(offset: start, length: pc + imm32Size - start, mnemonic: .other, immediate: 0, displacement: 0)

        // mov r32, imm32 (B8..BF)
        case 0xB8...0xBF:
            guard pc + imm32Size <= limit else { return nil }
            let imm = operandSize16
                ? UInt32(BinaryIO.readUInt16(data, at: pc) ?? 0)
                : (BinaryIO.readUInt32(data, at: pc) ?? 0)
            return Instruction(offset: start, length: pc + imm32Size - start, mnemonic: .movRegImm, immediate: imm, displacement: 0)

        // mov r8, imm8 (B0..B7)
        case 0xB0...0xB7:
            guard pc + 1 <= limit else { return nil }
            return Instruction(offset: start, length: pc + 1 - start, mnemonic: .other, immediate: 0, displacement: 0)

        // add eax, imm32 (05)
        case 0x05:
            guard pc + imm32Size <= limit else { return nil }
            let imm = operandSize16
                ? UInt32(BinaryIO.readUInt16(data, at: pc) ?? 0)
                : (BinaryIO.readUInt32(data, at: pc) ?? 0)
            return Instruction(offset: start, length: pc + imm32Size - start, mnemonic: .addRegImm, immediate: imm, displacement: Int32(bitPattern: imm))

        // mov eax, [moffs32] (A1)
        case 0xA1:
            guard pc + 4 <= limit else { return nil }
            let disp = BinaryIO.readInt32(data, at: pc) ?? 0
            return Instruction(offset: start, length: pc + 4 - start, mnemonic: .movRegMem, immediate: 0, displacement: disp)

        // mov [moffs32], eax (A3) / test eax, imm32 (A9)
        case 0xA3, 0xA9:
            guard pc + 4 <= limit else { return nil }
            return Instruction(offset: start, length: pc + 4 - start, mnemonic: .other, immediate: 0, displacement: 0)

        // ALU rm8/rm32 with imm8 (04, 0C, 14, 1C, 24, 2C, 34, 3C, A8)
        case 0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C, 0xA8:
            guard pc + 1 <= limit else { return nil }
            return Instruction(offset: start, length: pc + 1 - start, mnemonic: .other, immediate: 0, displacement: 0)

        // ALU eax, imm32 (0D, 15, 1D, 25, 2D, 35, 3D)
        case 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D:
            guard pc + imm32Size <= limit else { return nil }
            return Instruction(offset: start, length: pc + imm32Size - start, mnemonic: .other, immediate: 0, displacement: 0)

        // ModR/M without immediate: 00..03, 08..0B, 10..13, 18..1B, 20..23, 28..2B, 30..33, 38..3B, 84..8B, 8D, 8F, D0..D3, FE, FF
        case 0x00...0x03, 0x08...0x0B, 0x10...0x13, 0x18...0x1B,
             0x20...0x23, 0x28...0x2B, 0x30...0x33, 0x38...0x3B,
             0x84...0x8B, 0x8D, 0x8F, 0xD0...0xD3, 0xFE, 0xFF:
            guard let (modrmLen, mod, _, disp) = parseModRM(data, at: pc, limit: limit) else { return nil }
            pc += modrmLen
            let mnemonic: Mnemonic
            if op == 0x8B && mod != 3 {
                mnemonic = .movRegMem
            } else if op == 0x8D && mod != 3 {
                mnemonic = .leaRegMem
            } else {
                mnemonic = .other
            }
            return Instruction(offset: start, length: pc - start, mnemonic: mnemonic, immediate: 0, displacement: disp)

        // ModR/M + imm8: 80, 82, 83, C0, C1, C6
        case 0x80, 0x82, 0x83, 0xC0, 0xC1, 0xC6:
            guard let (modrmLen, _, reg, _) = parseModRM(data, at: pc, limit: limit) else { return nil }
            pc += modrmLen
            guard pc + 1 <= limit else { return nil }
            let imm8 = Int8(bitPattern: data[pc])
            pc += 1
            let mnemonic: Mnemonic = (op == 0x83 && reg == 0) ? .addRegImm : .other
            return Instruction(offset: start, length: pc - start, mnemonic: mnemonic, immediate: UInt32(bitPattern: Int32(imm8)), displacement: Int32(imm8))

        // ModR/M + imm32: 81, C7
        case 0x81, 0xC7:
            guard let (modrmLen, mod, reg, disp) = parseModRM(data, at: pc, limit: limit) else { return nil }
            pc += modrmLen
            guard pc + imm32Size <= limit else { return nil }
            let imm = operandSize16
                ? UInt32(BinaryIO.readUInt16(data, at: pc) ?? 0)
                : (BinaryIO.readUInt32(data, at: pc) ?? 0)
            pc += imm32Size
            let mnemonic: Mnemonic
            if op == 0xC7 && reg == 0 {
                mnemonic = (mod == 3) ? .movRegImm : .movMemImm
            } else if op == 0x81 && reg == 0 {
                mnemonic = .addRegImm
            } else {
                mnemonic = .other
            }
            return Instruction(offset: start, length: pc - start, mnemonic: mnemonic, immediate: imm, displacement: disp)

        // Two-byte opcode prefix 0x0F
        case 0x0F:
            guard pc < limit else { return nil }
            let op2 = data[pc]
            pc += 1
            if (0x80...0x8F).contains(op2) { // jcc rel32
                guard pc + imm32Size <= limit else { return nil }
                return Instruction(offset: start, length: pc + imm32Size - start, mnemonic: .other, immediate: 0, displacement: 0)
            }
            // Most 0F opcodes we might encounter in stubs use ModR/M
            guard let (modrmLen, _, _, _) = parseModRM(data, at: pc, limit: limit) else { return nil }
            pc += modrmLen
            return Instruction(offset: start, length: pc - start, mnemonic: .other, immediate: 0, displacement: 0)

        default:
            return nil
        }
    }

    private static func parseModRM(_ data: Data, at offset: Int, limit: Int) -> (length: Int, mod: UInt8, reg: UInt8, disp: Int32)? {
        guard offset < limit else { return nil }
        let modrm = data[offset]
        let mod = (modrm >> 6) & 0x03
        let reg = (modrm >> 3) & 0x07
        let rm = modrm & 0x07

        var len = 1
        var disp: Int32 = 0

        if mod != 3 && rm == 4 {
            // SIB byte present
            guard offset + len < limit else { return nil }
            let sib = data[offset + len]
            len += 1
            let base = sib & 0x07
            if mod == 0 && base == 5 {
                guard offset + len + 4 <= limit else { return nil }
                disp = BinaryIO.readInt32(data, at: offset + len) ?? 0
                len += 4
                return (len, mod, reg, disp)
            }
        }

        switch mod {
        case 0:
            if rm == 5 {
                guard offset + len + 4 <= limit else { return nil }
                disp = BinaryIO.readInt32(data, at: offset + len) ?? 0
                len += 4
            }
        case 1:
            guard offset + len + 1 <= limit else { return nil }
            disp = Int32(Int8(bitPattern: data[offset + len]))
            len += 1
        case 2:
            guard offset + len + 4 <= limit else { return nil }
            disp = BinaryIO.readInt32(data, at: offset + len) ?? 0
            len += 4
        default:
            break
        }

        return (len, mod, reg, disp)
    }
}
