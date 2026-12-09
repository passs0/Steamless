import Foundation

public struct SteamlessOptions: Sendable, Equatable {
    public var verboseOutput: Bool
    public var keepBindSection: Bool
    public var dumpPayloadToDisk: Bool
    public var dumpSteamDrmpToDisk: Bool
    public var useExperimentalFeatures: Bool
    public var dontRealignSections: Bool
    public var zeroDosStubData: Bool
    public var recalculateFileChecksum: Bool

    public init(
        verboseOutput: Bool = true,
        keepBindSection: Bool = false,
        dumpPayloadToDisk: Bool = false,
        dumpSteamDrmpToDisk: Bool = false,
        useExperimentalFeatures: Bool = false,
        dontRealignSections: Bool = true,
        zeroDosStubData: Bool = true,
        recalculateFileChecksum: Bool = false
    ) {
        self.verboseOutput = verboseOutput
        self.keepBindSection = keepBindSection
        self.dumpPayloadToDisk = dumpPayloadToDisk
        self.dumpSteamDrmpToDisk = dumpSteamDrmpToDisk
        self.useExperimentalFeatures = useExperimentalFeatures
        self.dontRealignSections = dontRealignSections
        self.zeroDosStubData = zeroDosStubData
        self.recalculateFileChecksum = recalculateFileChecksum
    }
}

public enum LogMessageType: String, Sendable {
    case information
    case debug
    case warning
    case error
    case success
}

public struct SteamlessLogEntry: Identifiable, Sendable {
    public let id = UUID()
    public let source: String
    public let message: String
    public let type: LogMessageType
    public let timestamp = Date()

    public init(source: String, message: String, type: LogMessageType) {
        self.source = source
        self.message = message
        self.type = type
    }
}

public protocol SteamlessUnpacker: Sendable {
    var name: String { get }
    var description: String { get }
    func canProcessFile(_ pe: PEFile) -> Bool
    func processFile(_ pe: PEFile, options: SteamlessOptions, log: (String, LogMessageType) -> Void) -> Bool
}

public struct UnpackResult: Sendable {
    public let success: Bool
    public let unpackerName: String?
    public let outputPath: String?
}
