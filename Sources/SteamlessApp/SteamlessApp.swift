import AppKit
import SteamlessKit
import SwiftUI
import UniformTypeIdentifiers

@MainActor
final class SteamlessViewModel: ObservableObject {
    @Published var selectedFiles: [URL] = []
    @Published var options = SteamlessOptions()
    @Published var logs: [SteamlessLogEntry] = []
    @Published var isProcessing = false
    @Published var lastUnpackedURL: URL?

    private let engine = SteamlessEngine()

    func pickFiles() {
        let panel = NSOpenPanel()
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.allowedContentTypes = [
            UTType(filenameExtension: "exe") ?? .data,
            UTType(filenameExtension: "dll") ?? .data
        ]
        if panel.runModal() == .OK {
            addFiles(panel.urls)
        }
    }

    func addFiles(_ urls: [URL]) {
        for url in urls where !selectedFiles.contains(url) {
            selectedFiles.append(url)
        }
    }

    func removeFile(_ url: URL) {
        selectedFiles.removeAll { $0 == url }
    }

    func clearLogs() {
        logs.removeAll()
    }

    func unpackAll() {
        guard !selectedFiles.isEmpty, !isProcessing else { return }
        isProcessing = true
        lastUnpackedURL = nil
        let filesToProcess = selectedFiles
        let opts = options
        let engine = self.engine

        Task.detached(priority: .userInitiated) {
            for url in filesToProcess {
                let path = url.path
                let result = engine.unpack(filePath: path, options: opts) { entry in
                    Task { @MainActor [weak self] in
                        self?.logs.append(entry)
                    }
                }
                if result.success, let outPath = result.outputPath {
                    let outURL = URL(fileURLWithPath: outPath)
                    await MainActor.run { [weak self] in
                        self?.lastUnpackedURL = outURL
                    }
                }
            }
            await MainActor.run { [weak self] in
                self?.isProcessing = false
            }
        }
    }

    func revealLastUnpacked() {
        guard let url = lastUnpackedURL else { return }
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }
}

struct ContentView: View {
    @StateObject private var vm = SteamlessViewModel()
    @State private var isDropTargeted = false

    var body: some View {
        NavigationSplitView {
            List {
                Section("Files") {
                    if vm.selectedFiles.isEmpty {
                        Text("Drop .exe / .dll files or click Add…")
                            .foregroundStyle(.secondary)
                            .font(.callout)
                    } else {
                        ForEach(vm.selectedFiles, id: \.self) { url in
                            HStack {
                                Image(systemName: "doc.fill")
                                    .foregroundStyle(.secondary)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(url.lastPathComponent)
                                        .lineLimit(1)
                                    Text(url.deletingLastPathComponent().path)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                                Spacer()
                                Button {
                                    vm.removeFile(url)
                                } label: {
                                    Image(systemName: "xmark.circle.fill")
                                        .foregroundStyle(.tertiary)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                    }
                }

                Section("Options") {
                    Toggle("Verbose Debug Output", isOn: $vm.options.verboseOutput)
                    Toggle("Keep .bind Section", isOn: $vm.options.keepBindSection)
                    Toggle("Zero DOS Stub Data", isOn: $vm.options.zeroDosStubData)
                    Toggle("Don't Realign Sections", isOn: $vm.options.dontRealignSections)
                    Toggle("Recalculate PE Checksum", isOn: $vm.options.recalculateFileChecksum)
                    Toggle("Dump Payload to Disk", isOn: $vm.options.dumpPayloadToDisk)
                    Toggle("Dump SteamDRMP.dll", isOn: $vm.options.dumpSteamDrmpToDisk)
                    Toggle("Experimental Features", isOn: $vm.options.useExperimentalFeatures)
                }
            }
            .navigationSplitViewColumnWidth(min: 250, ideal: 280, max: 340)
        } detail: {
            VStack(spacing: 0) {
                // Dropzone header
                ZStack {
                    RoundedRectangle(cornerRadius: 12)
                        .strokeBorder(
                            isDropTargeted ? Color.accentColor : Color.secondary.opacity(0.3),
                            style: StrokeStyle(lineWidth: 1.5, dash: [6])
                        )
                        .background(
                            RoundedRectangle(cornerRadius: 12)
                                .fill(isDropTargeted ? Color.accentColor.opacity(0.08) : Color.clear)
                        )

                    HStack(spacing: 12) {
                        Image(systemName: "shippingbox.and.arrow.backward")
                            .font(.title2)
                            .foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Drop Windows PE Executables Here")
                                .font(.headline)
                            Text("Supports SteamStub 1.0, 2.0, 2.1, 3.0 & 3.1 (x86 / x64) natively on Apple Silicon")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                    .padding(.horizontal, 16)
                }
                .frame(height: 68)
                .padding()
                .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
                    for provider in providers {
                        _ = provider.loadObject(ofClass: URL.self) { url, _ in
                            if let url {
                                Task { @MainActor in
                                    vm.addFiles([url])
                                }
                            }
                        }
                    }
                    return true
                }

                Divider()

                // Log output console
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 4) {
                            if vm.logs.isEmpty {
                                ContentUnavailableView(
                                    "Ready to Unpack",
                                    systemImage: "cpu",
                                    description: Text("Add one or more SteamStub-packed PE files and click Unpack.")
                                )
                                .frame(maxWidth: .infinity, minHeight: 260)
                            } else {
                                ForEach(vm.logs) { entry in
                                    HStack(alignment: .top, spacing: 8) {
                                        Text("[\(entry.source)]")
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(.secondary)
                                        Text(entry.message)
                                            .font(.system(.caption, design: .monospaced))
                                            .foregroundStyle(color(for: entry.type))
                                            .textSelection(.enabled)
                                    }
                                    .id(entry.id)
                                }
                            }
                        }
                        .padding()
                    }
                    .onChange(of: vm.logs.count) { _, _ in
                        if let last = vm.logs.last {
                            proxy.scrollTo(last.id, anchor: .bottom)
                        }
                    }
                }
            }
            .toolbar {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button {
                        vm.pickFiles()
                    } label: {
                        Label("Add Files", systemImage: "plus")
                    }

                    Button {
                        vm.clearLogs()
                    } label: {
                        Label("Clear Log", systemImage: "trash")
                    }
                    .disabled(vm.logs.isEmpty)

                    if vm.lastUnpackedURL != nil {
                        Button {
                            vm.revealLastUnpacked()
                        } label: {
                            Label("Show in Finder", systemImage: "folder")
                        }
                    }

                    Button {
                        vm.unpackAll()
                    } label: {
                        if vm.isProcessing {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Label("Unpack", systemImage: "play.fill")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(vm.selectedFiles.isEmpty || vm.isProcessing)
                }
            }
        }
        .frame(minWidth: 760, minHeight: 480)
    }

    private func color(for type: LogMessageType) -> Color {
        switch type {
        case .information: return .primary
        case .debug: return .secondary
        case .warning: return .orange
        case .error: return .red
        case .success: return .green
        }
    }
}

@main
struct SteamlessMacApp: App {
    init() {
        NSApplication.shared.setActivationPolicy(.regular)
        NSApplication.shared.activate(ignoringOtherApps: true)
    }

    var body: some Scene {
        WindowGroup("Steamless") {
            ContentView()
        }
        .windowStyle(.automatic)
    }
}
