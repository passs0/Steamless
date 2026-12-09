import Foundation

/// Pure Swift implementation of the standard Windows PE/COFF checksum algorithm
/// (equivalent to `imagehlp!MapFileAndCheckSum` without any Win32 dependency).
public enum PEChecksum {
    /// Computes the PE checksum for `data`, skipping the 4-byte `CheckSum` field
    /// inside the Optional Header, and returns the updated checksum.
    public static func calculate(data: Data) -> UInt32? {
        guard data.count >= 64,
              BinaryIO.readUInt16(data, at: 0) == 0x5A4D, // "MZ"
              let eLfanew = BinaryIO.readUInt32(data, at: 60),
              Int(eLfanew) + 4 + 20 + 68 <= data.count,
              BinaryIO.readUInt32(data, at: Int(eLfanew)) == 0x00004550 // "PE\0\0"
        else {
            return nil
        }

        // CheckSum is at offset 64 inside OptionalHeader (e_lfanew + 4 + 20 + 64).
        let checksumOffset = Int(eLfanew) + 4 + 20 + 64
        var sum: UInt64 = 0
        let count = data.count

        var i = 0
        while i + 1 < count {
            if i == checksumOffset || i == checksumOffset + 2 {
                i += 2
                continue
            }
            let word = UInt64(data[i]) | (UInt64(data[i + 1]) << 8)
            sum += word
            sum = (sum & 0xFFFF) + (sum >> 16)
            i += 2
        }

        if i < count {
            sum += UInt64(data[i])
            sum = (sum & 0xFFFF) + (sum >> 16)
        }

        sum = (sum & 0xFFFF) + (sum >> 16)
        return UInt32(truncatingIfNeeded: sum + UInt64(count))
    }

    /// Updates the PE `CheckSum` field in-place in `data`.
    @discardableResult
    public static func updateInPlace(_ data: inout Data) -> Bool {
        guard let checksum = calculate(data: data),
              let eLfanew = BinaryIO.readUInt32(data, at: 60)
        else {
            return false
        }
        let checksumOffset = Int(eLfanew) + 4 + 20 + 64
        BinaryIO.writeUInt32(checksum, to: &data, at: checksumOffset)
        return true
    }
}
