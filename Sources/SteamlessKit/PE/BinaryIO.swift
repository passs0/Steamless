import Foundation

/// Little-endian binary reading and writing helpers for PE and SteamStub structures.
public enum BinaryIO {
    @inline(__always)
    public static func readUInt16(_ data: Data, at offset: Int) -> UInt16? {
        guard offset >= 0, offset + 2 <= data.count else { return nil }
        return UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    @inline(__always)
    public static func readUInt32(_ data: Data, at offset: Int) -> UInt32? {
        guard offset >= 0, offset + 4 <= data.count else { return nil }
        return UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    @inline(__always)
    public static func readInt32(_ data: Data, at offset: Int) -> Int32? {
        guard let u = readUInt32(data, at: offset) else { return nil }
        return Int32(bitPattern: u)
    }

    @inline(__always)
    public static func readUInt64(_ data: Data, at offset: Int) -> UInt64? {
        guard offset >= 0, offset + 8 <= data.count else { return nil }
        let lo = UInt64(readUInt32(data, at: offset)!)
        let hi = UInt64(readUInt32(data, at: offset + 4)!)
        return lo | (hi << 32)
    }

    @inline(__always)
    public static func writeUInt16(_ value: UInt16, to data: inout Data, at offset: Int) {
        data[offset] = UInt8(truncatingIfNeeded: value)
        data[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
    }

    @inline(__always)
    public static func writeUInt32(_ value: UInt32, to data: inout Data, at offset: Int) {
        data[offset] = UInt8(truncatingIfNeeded: value)
        data[offset + 1] = UInt8(truncatingIfNeeded: value >> 8)
        data[offset + 2] = UInt8(truncatingIfNeeded: value >> 16)
        data[offset + 3] = UInt8(truncatingIfNeeded: value >> 24)
    }

    @inline(__always)
    public static func writeUInt64(_ value: UInt64, to data: inout Data, at offset: Int) {
        writeUInt32(UInt32(truncatingIfNeeded: value), to: &data, at: offset)
        writeUInt32(UInt32(truncatingIfNeeded: value >> 32), to: &data, at: offset + 4)
    }

    @inline(__always)
    public static func uint32Bytes(_ value: UInt32) -> [UInt8] {
        [
            UInt8(truncatingIfNeeded: value),
            UInt8(truncatingIfNeeded: value >> 8),
            UInt8(truncatingIfNeeded: value >> 16),
            UInt8(truncatingIfNeeded: value >> 24)
        ]
    }

    @inline(__always)
    public static func uint64Bytes(_ value: UInt64) -> [UInt8] {
        uint32Bytes(UInt32(truncatingIfNeeded: value)) +
        uint32Bytes(UInt32(truncatingIfNeeded: value >> 32))
    }
}
