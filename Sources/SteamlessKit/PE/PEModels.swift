import Foundation

/// Parsed PE section header (40 bytes in PE/COFF).
public struct PESectionHeader: Equatable, Sendable {
    public var rawBytes: Data
    public var name: String
    public var virtualSize: UInt32
    public var virtualAddress: UInt32
    public var sizeOfRawData: UInt32
    public var pointerToRawData: UInt32
    public var characteristics: UInt32

    public static let byteSize = 40

    public init?(data: Data, offset: Int) {
        guard offset >= 0, offset + Self.byteSize <= data.count else { return nil }
        let slice = Data(data[offset..<(offset + Self.byteSize)])
        self.rawBytes = slice

        // Section name is up to 8 ASCII bytes, null-padded.
        let nameBytes = slice.prefix(8).prefix(while: { $0 != 0 })
        self.name = String(decoding: nameBytes, as: UTF8.self)
        self.virtualSize = BinaryIO.readUInt32(slice, at: 8) ?? 0
        self.virtualAddress = BinaryIO.readUInt32(slice, at: 12) ?? 0
        self.sizeOfRawData = BinaryIO.readUInt32(slice, at: 16) ?? 0
        self.pointerToRawData = BinaryIO.readUInt32(slice, at: 20) ?? 0
        self.characteristics = BinaryIO.readUInt32(slice, at: 36) ?? 0
    }

    public mutating func syncRawBytes() {
        BinaryIO.writeUInt32(virtualSize, to: &rawBytes, at: 8)
        BinaryIO.writeUInt32(virtualAddress, to: &rawBytes, at: 12)
        BinaryIO.writeUInt32(sizeOfRawData, to: &rawBytes, at: 16)
        BinaryIO.writeUInt32(pointerToRawData, to: &rawBytes, at: 20)
        BinaryIO.writeUInt32(characteristics, to: &rawBytes, at: 36)
    }
}

/// PE TLS directory metadata extracted during parsing.
public struct PETlsInfo: Sendable {
    public let addressOfCallbacksVA: UInt64
    public let callbacks: [UInt64]
}
