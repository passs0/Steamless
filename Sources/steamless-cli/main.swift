import Foundation
import SteamlessKit

private let versionString = "1.0.0"

private func printHeader() {
    print("Steamless (arm64 native) - SteamStub Unpacker for Apple Silicon v\(versionString)")
    print("Cleanroom Swift/macOS port supporting SteamStub Variants 1.0, 2.0, 2.1, 3.0, 3.1 (x86/x64)\n")
}

private func printHelp() {
    print("""
    Usage:
        steamless [options] <file> [file2 ...]

    Options:
        --quiet          Disables output of debug log messages.
        --keepbind       Keeps the .bind section in the unpacked file.
        --keepstub       Keeps the DOS stub in the unpacked file.
        --dumppayload    Dumps the stub payload to disk.
        --dumpdrmp       Dumps the SteamDRMP.dll to disk.
        --realign        Realigns the unpacked file sections.
        --recalcchecksum Recalculates the unpacked file checksum.
        --exp            Use experimental features.
        --help, -h       Prints this help message.
        --version, -v    Prints version information.
    """)
}

var options = SteamlessOptions()
var files: [String] = []
var showHelp = false
var showVersion = false

for arg in CommandLine.arguments.dropFirst() {
    switch arg.lowercased() {
    case "--quiet": options.verboseOutput = false
    case "--keepbind": options.keepBindSection = true
    case "--keepstub": options.zeroDosStubData = false
    case "--dumppayload": options.dumpPayloadToDisk = true
    case "--dumpdrmp": options.dumpSteamDrmpToDisk = true
    case "--realign": options.dontRealignSections = false
    case "--recalcchecksum": options.recalculateFileChecksum = true
    case "--exp": options.useExperimentalFeatures = true
    case "--help", "-h": showHelp = true
    case "--version", "-v": showVersion = true
    default:
        if !arg.hasPrefix("-") {
            files.append(arg)
        }
    }
}

printHeader()

if showVersion {
    exit(0)
}

if showHelp || files.isEmpty {
    printHelp()
    exit(showHelp ? 0 : 1)
}

let engine = SteamlessEngine()
var allSucceeded = true

for file in files {
    guard FileManager.default.fileExists(atPath: file) else {
        print("[Steamless] Invalid input file: \(file)")
        allSucceeded = false
        continue
    }

    let result = engine.unpack(filePath: file, options: options) { entry in
        print("[\(entry.source)] \(entry.message)")
    }
    if !result.success {
        allSucceeded = false
    }
}

exit(allSucceeded ? 0 : 1)
