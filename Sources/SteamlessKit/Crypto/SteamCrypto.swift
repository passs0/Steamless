import Foundation

/// SteamStub XOR and modified-XTEA decryption primitives.
public enum SteamCrypto {
    /// Rolling 32-bit XOR decryption used for SteamStub headers, payloads, and v2.0 code sections.
    ///
    /// If `initialKey` is `0`, the first 4 bytes of `data` are read as the initial key
    /// and decryption begins at byte offset 4. Returns the final XOR key.
    @discardableResult
    public static func steamXor(_ data: inout Data, size: Int? = nil, initialKey: UInt32 = 0) -> UInt32 {
        let limit = min(size ?? data.count, data.count)
        var offset = 0
        var key = initialKey

        if key == 0 {
            guard limit >= 4 else { return 0 }
            key = BinaryIO.readUInt32(data, at: 0) ?? 0
            offset = 4
        }

        while offset + 4 <= limit {
            let val = BinaryIO.readUInt32(data, at: offset) ?? 0
            BinaryIO.writeUInt32(val ^ key, to: &data, at: offset)
            key = val
            offset += 4
        }

        return key
    }

    /// Standard 32-round XTEA block decryption for a 64-bit `(v1, v2)` block.
    public static func xteaDecryptBlock(v1: UInt32, v2: UInt32, keys: [UInt32], rounds: UInt32 = 32) -> (UInt32, UInt32) {
        let delta: UInt32 = 0x9E3779B9
        var sum = delta &* rounds
        var x1 = v1
        var x2 = v2

        for _ in 0..<rounds {
            let k2 = keys[Int((sum >> 11) & 3)]
            x2 = x2 &- ((((x1 << 4) ^ (x1 >> 5)) &+ x1) ^ (sum &+ k2))
            sum = sum &- delta
            let k1 = keys[Int(sum & 3)]
            x1 = x1 &- ((((x2 << 4) ^ (x2 >> 5)) &+ x2) ^ (sum &+ k1))
        }

        return (x1, x2)
    }

    /// Decrypts `SteamDRMP.dll` using modified XTEA-CBC with initial IV `(0x55555555, 0x55555555)`.
    public static func decryptSteamDrmp(_ data: inout Data, size: Int? = nil, keys: [UInt32]) {
        guard keys.count >= 4 else { return }
        let limit = min(size ?? data.count, data.count)
        var v1: UInt32 = 0x55555555
        var v2: UInt32 = 0x55555555

        var offset = 0
        while offset + 8 <= limit {
            let d1 = BinaryIO.readUInt32(data, at: offset) ?? 0
            let d2 = BinaryIO.readUInt32(data, at: offset + 4) ?? 0

            let (r1, r2) = xteaDecryptBlock(v1: d1, v2: d2, keys: keys)
            BinaryIO.writeUInt32(r1 ^ v1, to: &data, at: offset)
            BinaryIO.writeUInt32(r2 ^ v2, to: &data, at: offset + 4)

            v1 = d1
            v2 = d2
            offset += 8
        }
    }
}
