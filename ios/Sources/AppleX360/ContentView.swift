import SwiftUI
import UniformTypeIdentifiers
#if canImport(UIKit)
import UIKit
#endif

/// AppleX360 builder — runs on iPhone/iPad. Pick a dump from Files,
/// inspect it on-device, run the pipeline, export the unsigned guest +
/// data folder for external signing (iOS won't let an app sign/install
/// another app itself).
struct ContentView: View {
    private let stages = ["Inspect", "Extract", "Verify", "Decrypt", "Lift", "Compile", "Package"]
    private let accent = Color(red: 0.61, green: 0.94, blue: 0.04)

    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var stageState: [Int: String] = [:] // index -> done|stop
    @State private var log = """
    Welcome. Build game from ISO runs inspect → extract → verify → decrypt → lift → compile → package (resumable).
    Supported profiles: exact builds only. Bring your own dump.
    """
    @State private var status = "Ready"
    @State private var picking = false
    @State private var pickedName: String?
    @State private var pickedKind: String?

    var body: some View {
        ZStack {
            LinearGradient(
                colors: [Color(red: 0.05, green: 0.07, blue: 0.02),
                         Color(red: 0.10, green: 0.14, blue: 0.06),
                         Color(red: 0.04, green: 0.06, blue: 0.02)],
                startPoint: .topLeading, endPoint: .bottomTrailing
            ).ignoresSafeArea()

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    header
                    if sizeClass == .regular {
                        HStack(alignment: .top, spacing: 18) {
                            heroCard
                            VStack(spacing: 18) { pipelineCard; engineCard }
                                .frame(width: 340)
                        }
                    } else {
                        heroCard
                        pipelineCard
                        engineCard
                    }
                    logCard
                    Text("Unsigned guest + data folder out — signing stays in your external app.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                .padding(20)
            }
        }
        .foregroundStyle(.white)
        .fileImporter(isPresented: $picking, allowedContentTypes: [.data, .item]) { result in
            if case .success(let url) = result { inspect(url) }
        }
    }

    private var header: some View {
        HStack(alignment: .firstTextBaseline) {
            Text("Apple").font(.title3).fontWeight(.light)
                + Text("X360").font(.title3).fontWeight(.heavy).foregroundStyle(accent)
            Spacer()
            Text("sign externally • no Apple ID inside")
                .font(.footnote).foregroundStyle(.secondary)
        }
    }

    private var heroCard: some View {
        card {
            VStack(alignment: .leading, spacing: 16) {
                Text("XBOX 360 → NATIVE iOS ENGINE")
                    .font(.caption).fontWeight(.bold).foregroundStyle(accent)
                Text("Your Xbox 360 dump,\nnative on iPhone.")
                    .font(.system(size: 40, weight: .semibold))
                Text("Recompiled ahead of time into a native ARM64 guest for iPhone. Quietly, exactly, no emulator, no JIT.")
                    .foregroundStyle(.secondary)
                HStack(spacing: 10) {
                    chip("Exact profiles"); chip("Bring your own dump"); chip("iOS 17+")
                }
                HStack(spacing: 14) {
                    Button { build() } label: {
                        Label("BUILD GAME", systemImage: "play.fill")
                            .fontWeight(.bold).padding(.horizontal, 10).padding(.vertical, 6)
                    }
                    .buttonStyle(.borderedProminent).tint(accent).foregroundStyle(.black)
                    Button("Inspect ISO") { picking = true }
                        .buttonStyle(.bordered).tint(.white)
                }
                if let pickedName {
                    Text(pickedName).font(.footnote).foregroundStyle(.secondary)
                }
            }
        }
    }

    private var pipelineCard: some View {
        card {
            VStack(alignment: .leading, spacing: 10) {
                Text("BUILD PIPELINE").font(.caption).tracking(3)
                ForEach(Array(stages.enumerated()), id: \.offset) { index, stage in
                    HStack(spacing: 12) {
                        ZStack {
                            Circle().fill(stageColor(index)).frame(width: 22, height: 22)
                            Text("\(index + 1)").font(.caption2)
                        }
                        Text(stage).foregroundStyle(stageState[index] == nil ? .secondary : .primary)
                    }
                }
            }
        }
    }

    private var engineCard: some View {
        card {
            VStack(alignment: .leading, spacing: 10) {
                Text("ON-DEVICE ENGINE").font(.caption).tracking(3)
                engineRow("Inspector (XEX/XGD/GOD)", ready: true)
                engineRow("Extractor", ready: false)
                engineRow("Xenon → ARM64 lifter", ready: false)
                engineRow("Xenos → Metal", ready: false)
            }
        }
    }

    private var logCard: some View {
        card {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 16) {
                    Text("LOG").font(.caption).tracking(3)
                    Text(status).font(.footnote).foregroundStyle(.secondary)
                    Spacer()
                    Button("Copy") {
                        #if canImport(UIKit)
                        UIPasteboard.general.string = log
                        #endif
                    }
                    Button("Clear") { log = "" }
                    ShareLink(item: log) { Text("Export log").fontWeight(.bold) }
                        .foregroundStyle(accent)
                }
                ScrollView {
                    Text(log)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(height: 150)
            }
        }
    }

    // MARK: - pieces

    private func card<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        content()
            .padding(24)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 22))
            .overlay(RoundedRectangle(cornerRadius: 22).stroke(.white.opacity(0.12)))
    }

    private func chip(_ text: String) -> some View {
        Text(text).font(.subheadline)
            .padding(.horizontal, 14).padding(.vertical, 7)
            .overlay(Capsule().stroke(.white.opacity(0.25)))
    }

    private func engineRow(_ name: String, ready: Bool) -> some View {
        HStack {
            Text(name)
            Spacer()
            Text(ready ? "● ready" : "● roadmap")
                .foregroundStyle(ready ? Color.green : Color.orange)
        }
        .font(.subheadline)
    }

    private func stageColor(_ index: Int) -> Color {
        switch stageState[index] {
        case "done": return Color(red: 0.06, green: 0.49, blue: 0.06)
        case "stop": return Color(red: 0.54, green: 0.35, blue: 0.07)
        default: return .white.opacity(0.15)
        }
    }

    // MARK: - actions

    private func appendLog(_ line: String) {
        log += (log.isEmpty ? "" : "\n") + line
    }

    private func inspect(_ url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        stageState = [:]
        status = "Inspecting"
        pickedName = url.lastPathComponent
        do {
            let result = try DumpInspector.inspect(url: url)
            pickedKind = result.kind
            appendLog("[inspect] \(url.lastPathComponent): kind=\(result.kind) — \(result.detail)")
            if result.kind == "unknown" {
                stageState[0] = "stop"; status = "Stopped"
            } else {
                stageState[0] = "done"; status = "Ready"
            }
        } catch {
            pickedKind = nil
            stageState[0] = "stop"; status = "Stopped"
            appendLog("[inspect] failed: \(error.localizedDescription)")
        }
    }

    private func build() {
        guard let kind = pickedKind else {
            appendLog("[build] Pick a dump first: Inspect ISO.")
            picking = true
            return
        }
        guard kind != "unknown" else {
            appendLog("[build] STOP: unrecognized dump.")
            return
        }
        status = "Building"
        if kind == "xex2" {
            stageState[1] = "done"
            appendLog("[extract] bare XEX: nothing to extract")
            stageState[2] = "stop"
            appendLog("[verify] STOP: no exact profile matched yet. Unknown builds are never guessed.")
        } else {
            stageState[1] = "stop"
            appendLog("[extract] STOP: extraction from \(kind) is roadmap stage 2, not built yet.")
        }
        appendLog("[build] Pipeline stopped honestly — decrypt/lift/compile are not built yet. No fake build.")
        status = "Stopped"
    }
}
