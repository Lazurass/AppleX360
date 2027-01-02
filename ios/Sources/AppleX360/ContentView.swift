import Foundation
import SwiftUI
import UniformTypeIdentifiers
#if canImport(UIKit)
import UIKit
#endif

/// AppleX360 — Home / Library / Build / Settings.
/// UI locked 2027-01-02 (assets/ui-mockup-2027.webp): black +
/// purple glow, logo Home with Build Game + Recent Games, Library
/// cover grid with status pills, Build % ring + stages + log,
/// Settings accent/graphics/About, floating icon-only tab bar in
/// layout (never overlaying content). Recomp engine, not an
/// emulator: Xenon PowerPC → native ARM64 ahead of time,
/// Xenos → Metal, no JIT. Unbuilt stages stop honestly — the
/// Library button says Build, never Play: nothing here is
/// playable until a signed guest actually boots (playable:false).
struct ContentView: View {
    /// Dump types for the Files picker. Explicit extensions so .iso/.xex
    /// (and GOD containers, often extensionless or .god) are tappable
    /// instead of greyed out; .data fallback keeps anything else selectable.
    /// (.item alone is abstract and can grey files out.)
    private static let dumpTypes: [UTType] = {
        var types = ["iso", "xex", "god", "bin", "img"]
            .compactMap { UTType(filenameExtension: $0) }
        types.append(.data)
        return types
    }()

    private let stages = ["Inspect", "Extract", "Verify", "Decrypt",
                          "Lift", "Compile", "Package"]
    private let stageDetails = [
        "Checking dump structure", "Extracting game files",
        "Exact profile match", "Unpacking executable",
        "Translating PowerPC", "Compiling native ARM64",
        "Creating guest IPA",
    ]

    @AppStorage("accentName") private var accentName = "Purple"
    @AppStorage("retailKeyHex") private var retailKeyHex = ""
    /// Bring-up only: unresolved HLE/kernel stubs log + return 0
    /// instead of aborting. Default off (loud). Never a release claim.
    @AppStorage("weakStubs") private var weakStubs = false
    @State private var tab = 0
    @State private var stageState: [Int: String] = [:]
    @State private var log = "[inspect] ready\n[engine] recomp, not emu\n[profile] exact match only\n[sign] external, your app"
    @State private var logRestored = false
    @State private var status = "Ready"
    @State private var picking = false
    @State private var dumps: [(name: String, kind: String, url: URL)] = []
    @State private var pickedName: String?
    @State private var pickedKind: String?
    @State private var pickedURL: URL?
    @State private var building = false
    @State private var librarySearch = ""
    @State private var libraryFilter = "All"

    private var accent: Color {
        switch accentName {
        case "Xbox Green": return Color(red: 0.55, green: 0.86, blue: 0.08)
        case "Blue": return Color(red: 0.24, green: 0.63, blue: 1.0)
        case "Pink": return Color(red: 1.0, green: 0.35, blue: 0.65)
        case "Red": return Color(red: 1.0, green: 0.35, blue: 0.35)
        case "Orange": return Color(red: 1.0, green: 0.67, blue: 0.16)
        case "Teal": return Color(red: 0.16, green: 0.85, blue: 0.85)
        case "White": return .white
        default: return Color(red: 0.58, green: 0.35, blue: 1.0) // Purple
        }
    }

    private let colorOptions: [(name: String, color: Color)] = [
        ("Purple", Color(red: 0.58, green: 0.35, blue: 1.0)),
        ("Blue", Color(red: 0.24, green: 0.63, blue: 1.0)),
        ("Pink", Color(red: 1.0, green: 0.35, blue: 0.65)),
        ("Orange", Color(red: 1.0, green: 0.67, blue: 0.16)),
        ("Xbox Green", Color(red: 0.55, green: 0.86, blue: 0.08)),
        ("Teal", Color(red: 0.16, green: 0.85, blue: 0.85)),
        ("White", .white),
    ]

    var body: some View {
        ZStack {
            backdrop
            Group {
                switch tab {
                case 1: library
                case 2: buildTab
                case 3: settings
                default: home
                }
            }
        }
        .foregroundStyle(.white)
        .tint(accent)
        .safeAreaInset(edge: .bottom) { tabBar }
        .onAppear {
            if !logRestored {
                logRestored = true
                let previous = LogStore.read()
                if !previous.isEmpty {
                    log = String(previous.suffix(4000))
                }
                appendLog("[app] session started")
            }
        }
        .animation(.easeInOut(duration: 0.35), value: accentName)
        .preferredColorScheme(.dark)
        .fileImporter(isPresented: $picking,
                      allowedContentTypes: Self.dumpTypes,
                      allowsMultipleSelection: false) { result in
            if case .success(let urls) = result, let url = urls.first { inspect(url) }
        }
    }

    // MARK: - backdrop + glass + tab bar

    private var backdrop: some View {
        ZStack {
            Color.black
            Circle().fill(accent.opacity(0.32)).frame(width: 460, height: 460)
                .blur(radius: 130).offset(x: 0, y: 360)
            Circle().fill(Color.purple.opacity(0.18)).frame(width: 340, height: 340)
                .blur(radius: 120).offset(x: -170, y: -300)
        }
        .ignoresSafeArea()
    }

    private func glass<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        content()
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.white.opacity(0.055),
                        in: RoundedRectangle(cornerRadius: 20))
            .overlay(
                RoundedRectangle(cornerRadius: 20)
                    .stroke(Color.white.opacity(0.10), lineWidth: 1)
            )
    }

    private func screen<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) { content() }
                .padding(20)
        }
    }

    private var tabBar: some View {
        HStack(spacing: 6) {
            tabButton(0, "house.fill", "Home")
            tabButton(1, "square.grid.2x2.fill", "Library")
            tabButton(2, "hammer.fill", "Build")
            tabButton(3, "gearshape.fill", "Settings")
        }
        .padding(8)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 26))
        .overlay(RoundedRectangle(cornerRadius: 26)
            .stroke(Color.white.opacity(0.14), lineWidth: 1))
        .padding(.horizontal, 28)
        .padding(.bottom, 6)
    }

    private func tabButton(_ index: Int, _ symbol: String,
                           _ label: String) -> some View {
        Button { tab = index } label: {
            Image(systemName: symbol)
                .font(.title3)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)
                .background(tab == index ? accent : Color.clear,
                            in: RoundedRectangle(cornerRadius: 18))
                .foregroundStyle(tab == index ? .white : .secondary)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(label)
    }

    /// Green apple + white X, matching the locked logo
    /// (assets/logo.png) without bundling a second copy.
    private func logoMark(_ size: CGFloat) -> some View {
        ZStack {
            Image(systemName: "apple.logo")
                .font(.system(size: size))
                .foregroundStyle(Color(red: 0.45, green: 0.85, blue: 0.10))
            Image(systemName: "xmark")
                .font(.system(size: size * 0.34, weight: .black))
                .foregroundStyle(.white)
                .offset(y: size * 0.10)
        }
        .frame(width: size, height: size)
    }

    private func coverTile(_ name: String, height: CGFloat) -> some View {
        let hues: [Color] = [.purple, .blue, .teal, .orange, .pink, .green]
        let seed = name.unicodeScalars.reduce(0) { $0 + Int($1.value) }
        let base = hues[seed % hues.count]
        return ZStack {
            LinearGradient(colors: [base.opacity(0.85), .black],
                           startPoint: .topLeading, endPoint: .bottomTrailing)
            Text("X").font(.system(size: height * 0.42, weight: .black))
                .foregroundStyle(.white.opacity(0.9))
        }
        .frame(height: height)
        .clipShape(RoundedRectangle(cornerRadius: 14))
    }

    private func statusPill(_ dump: (name: String, kind: String, url: URL)) -> some View {
        let selected = pickedName == dump.name
        let text = building && selected ? "Building"
            : selected ? "Ready to build" : "Draft"
        let color: Color = selected ? .green : .gray
        return Text("● \(text)")
            .font(.caption2).fontWeight(.bold)
            .foregroundStyle(color)
            .padding(.horizontal, 8).padding(.vertical, 4)
            .background(color.opacity(0.16), in: Capsule())
    }

    private func select(_ dump: (name: String, kind: String, url: URL)) {
        pickedName = dump.name
        pickedKind = dump.kind
        pickedURL = dump.url
    }

    // MARK: - Home

    private var home: some View {
        screen {
            VStack(spacing: 6) {
                logoMark(96)
                Text("AppleX360").font(.system(size: 38, weight: .bold))
                Text("Xbox 360 Game Builder for iPhone")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
            .padding(.top, 12)
            Button {
                tab = 2
                build()
            } label: {
                HStack {
                    Image(systemName: "plus.circle")
                    Text("Build Game").fontWeight(.semibold)
                    Spacer()
                    Image(systemName: "chevron.right").font(.caption.bold())
                }
                .padding(.horizontal, 20).padding(.vertical, 17)
                .frame(maxWidth: .infinity)
            }
            .background(
                LinearGradient(colors: [accent, accent.opacity(0.65)],
                               startPoint: .leading, endPoint: .trailing),
                in: RoundedRectangle(cornerRadius: 16))
            .foregroundStyle(.white)
            .shadow(color: accent.opacity(0.55), radius: 16, y: 6)
            HStack {
                Text("Recent Games").font(.title3).fontWeight(.bold)
                Spacer()
                Button("See All") { tab = 1 }
                    .font(.subheadline).foregroundStyle(accent)
            }
            if dumps.isEmpty {
                Button { picking = true } label: {
                    glass {
                        HStack(spacing: 14) {
                            Image(systemName: "opticaldisc.fill")
                                .font(.title).foregroundStyle(accent)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("No games yet").font(.headline)
                                Text("Tap to add your dump — ISO / XEX / GOD")
                                    .font(.subheadline).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "plus").foregroundStyle(accent)
                        }
                    }
                }
                .buttonStyle(.plain)
            } else {
                ForEach(Array(dumps.reversed().prefix(3).enumerated()),
                        id: \.offset) { _, dump in
                    Button {
                        select(dump)
                        tab = 2
                    } label: {
                        glass {
                            HStack(spacing: 14) {
                                coverTile(dump.name, height: 54)
                                    .frame(width: 76)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(dump.name).font(.headline).lineLimit(1)
                                    Text(dump.kind.uppercased())
                                        .font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                statusPill(dump)
                                Image(systemName: "chevron.right")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                }
            }
            glass {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 12) {
                        iconTile("cube.fill")
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Storage").font(.headline)
                            Text(storageText).font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Manage") { tab = 3 }
                            .font(.subheadline).foregroundStyle(accent)
                    }
                    ProgressView(value: storageUsedFraction).tint(accent)
                }
            }
            Text("Recomp, not emu — Xenon → ARM64 • Xenos → Metal • no JIT")
                .font(.footnote).foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .center)
        }
    }

    // MARK: - Library

    private var filteredDumps: [(name: String, kind: String, url: URL)] {
        dumps.filter { dump in
            let matchesSearch = librarySearch.isEmpty
                || dump.name.localizedCaseInsensitiveContains(librarySearch)
            let selected = pickedName == dump.name
            let matchesFilter: Bool
            switch libraryFilter {
            case "Ready": matchesFilter = selected && !building
            case "Building": matchesFilter = selected && building
            case "Draft": matchesFilter = !selected
            default: matchesFilter = true
            }
            return matchesSearch && matchesFilter
        }
    }

    private var library: some View {
        screen {
            HStack {
                Text("Library").font(.largeTitle).fontWeight(.bold)
                Spacer()
                Button { picking = true } label: {
                    Image(systemName: "plus").font(.headline)
                        .frame(width: 40, height: 40)
                        .background(Color.white.opacity(0.08), in: Circle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Add dump")
            }
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("Search games", text: $librarySearch)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
            }
            .padding(12)
            .background(Color.white.opacity(0.07),
                        in: RoundedRectangle(cornerRadius: 12))
            HStack(spacing: 8) {
                ForEach(["All", "Ready", "Building", "Draft"], id: \.self) { name in
                    Button(name) { libraryFilter = name }
                        .font(.subheadline).fontWeight(.semibold)
                        .padding(.horizontal, 16).padding(.vertical, 8)
                        .background(libraryFilter == name
                                    ? accent : Color.white.opacity(0.08),
                                    in: Capsule())
                        .foregroundStyle(libraryFilter == name ? .white : .secondary)
                        .buttonStyle(.plain)
                }
            }
            if filteredDumps.isEmpty {
                glass {
                    VStack(spacing: 12) {
                        Image(systemName: "opticaldisc.fill")
                            .font(.system(size: 44)).foregroundStyle(accent)
                        Text(dumps.isEmpty ? "No games yet" : "Nothing matches")
                            .font(.headline)
                        Text("Tap + to add your dump — ISO / XEX / GOD")
                            .font(.subheadline).foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 18)
                }
            } else {
                LazyVGrid(columns: [GridItem(.flexible(), spacing: 14),
                                    GridItem(.flexible(), spacing: 14)],
                          spacing: 14) {
                    ForEach(Array(filteredDumps.enumerated()),
                            id: \.offset) { _, dump in
                        glass {
                            VStack(alignment: .leading, spacing: 8) {
                                coverTile(dump.name, height: 96)
                                Text(dump.name).font(.headline).lineLimit(1)
                                HStack {
                                    Text(dump.kind.uppercased())
                                        .font(.caption).foregroundStyle(.secondary)
                                    Spacer()
                                    statusPill(dump)
                                }
                                Button {
                                    select(dump)
                                    tab = 2
                                    build()
                                } label: {
                                    Label(building && pickedName == dump.name
                                          ? "Building…" : "Build",
                                          systemImage: "hammer.fill")
                                        .font(.subheadline).fontWeight(.semibold)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 10)
                                }
                                .background(accent,
                                            in: RoundedRectangle(cornerRadius: 12))
                                .foregroundStyle(.white)
                                .disabled(building)
                            }
                        }
                    }
                }
            }
            Text("Exact profiles — no guessing, ever. One profile per exact build.")
                .font(.footnote).foregroundStyle(.secondary)
        }
    }

    // MARK: - Build

    private var doneCount: Int {
        stageState.values.filter { $0 == "done" }.count
    }

    private var buildTab: some View {
        screen {
            HStack(spacing: 12) {
                if let pickedName {
                    coverTile(pickedName, height: 48).frame(width: 48)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text("Build").font(.largeTitle).fontWeight(.bold)
                    Text(pickedName ?? "No game selected — pick a dump first")
                        .font(.subheadline).foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
            }
            ZStack {
                Circle().stroke(Color.white.opacity(0.10), lineWidth: 14)
                    .frame(width: 190, height: 190)
                Circle()
                    .trim(from: 0, to: CGFloat(doneCount) / CGFloat(stages.count))
                    .stroke(accent, style: StrokeStyle(lineWidth: 14,
                                                       lineCap: .round))
                    .frame(width: 190, height: 190)
                    .rotationEffect(.degrees(-90))
                    .shadow(color: accent.opacity(0.6), radius: 12)
                VStack(spacing: 2) {
                    Text("\(doneCount * 100 / stages.count)%")
                        .font(.system(size: 44, weight: .bold))
                    Text(status).font(.subheadline).foregroundStyle(.secondary)
                    Text("\(doneCount)/\(stages.count) stages")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
            glass {
                VStack(alignment: .leading, spacing: 14) {
                    ForEach(Array(stages.enumerated()), id: \.offset) { index, stage in
                        HStack(spacing: 12) {
                            stageIcon(index)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(stage).font(.headline)
                                Text(stageDetails[index])
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(stageStateText(index))
                                .font(.caption).fontWeight(.bold)
                                .foregroundStyle(stageStateColor(index))
                        }
                    }
                }
            }
            glass {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 14) {
                        Text("Log").font(.headline)
                        Spacer()
                        Button("Copy") {
                            #if canImport(UIKit)
                            UIPasteboard.general.string = log
                            #endif
                        }
                        Button("Clear") { log = "" }
                        ShareLink(item: log) { Text("Export").fontWeight(.bold) }
                            .foregroundStyle(accent)
                    }
                    .font(.subheadline)
                    ScrollView {
                        Text(log)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundStyle(.green.opacity(0.9))
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .frame(height: 150)
                }
            }
            Button { build() } label: {
                HStack(spacing: 10) {
                    if building { ProgressView().tint(.white) }
                    Text(building ? "BUILDING…" : "BUILD").fontWeight(.black)
                }
                .frame(maxWidth: .infinity).padding(.vertical, 16)
            }
            .background(accent.opacity(building ? 0.55 : 1),
                        in: RoundedRectangle(cornerRadius: 16))
            .foregroundStyle(.white)
            .disabled(building)
            Text("Compile stays orange until a signed guest boots — playable:false, no fake green.")
                .font(.footnote).foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .center)
        }
    }

    private func stageIcon(_ index: Int) -> some View {
        let symbol: String
        let color: Color
        switch stageState[index] {
        case "done": symbol = "checkmark.circle.fill"; color = .green
        case "stop": symbol = "exclamationmark.circle.fill"; color = .orange
        default:
            if building && index == (0..<stages.count).first(where: {
                stageState[$0] == nil
            }) {
                symbol = "hammer.circle.fill"; color = accent
            } else {
                symbol = "circle"; color = .gray
            }
        }
        return Image(systemName: symbol)
            .font(.title2).foregroundStyle(color)
            .frame(width: 30)
    }

    private func stageStateText(_ index: Int) -> String {
        switch stageState[index] {
        case "done": return "Done"
        case "stop": return "Stopped"
        default:
            if building && index == (0..<stages.count).first(where: {
                stageState[$0] == nil
            }) { return "In progress" }
            return "Waiting"
        }
    }

    private func stageStateColor(_ index: Int) -> Color {
        switch stageStateText(index) {
        case "Done": return .green
        case "Stopped": return .orange
        case "In progress": return accent
        default: return .secondary
        }
    }

    // MARK: - Settings

    private var settings: some View {
        screen {
            Text("Settings").font(.largeTitle).fontWeight(.bold)
            glass {
                HStack(spacing: 14) {
                    logoMark(52)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("AppleX360").font(.headline)
                        Text("Version \(version) (\(buildNumber))")
                            .font(.subheadline).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text("BETA").font(.caption).fontWeight(.black)
                        .padding(.horizontal, 10).padding(.vertical, 5)
                        .background(accent, in: RoundedRectangle(cornerRadius: 8))
                }
            }
            sectionLabel("ACCENT COLOR")
            glass {
                HStack(spacing: 12) {
                    ForEach(colorOptions, id: \.name) { option in
                        Button { accentName = option.name } label: {
                            Circle().fill(option.color).frame(width: 38, height: 38)
                                .overlay(Circle().stroke(.white,
                                                         lineWidth: accentName == option.name ? 3 : 0))
                                .overlay {
                                    if accentName == option.name {
                                        Image(systemName: "checkmark")
                                            .font(.caption).fontWeight(.black)
                                            .foregroundStyle(.white)
                                    }
                                }
                        }
                        .accessibilityLabel(option.name)
                    }
                    Spacer()
                }
            }
            sectionLabel("GRAPHICS")
            glass {
                VStack(spacing: 0) {
                    settingRow("mountain.2.fill", "Renderer", "Xenos → Metal")
                    Divider().overlay(Color.white.opacity(0.12)).padding(.leading, 52)
                    settingRow("gauge.with.dots.needle.67percent",
                               "Per-game graphics", "In game, before Play")
                    Divider().overlay(Color.white.opacity(0.12)).padding(.leading, 52)
                    settingRow("hand.tap.fill", "Touch controls",
                               "Layout editor in game")
                }
            }
            sectionLabel("DECRYPT")
            glass {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 12) {
                        iconTile("key.fill")
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Retail key").font(.headline)
                            Text("Bring your own — never bundled")
                                .font(.subheadline).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Text("\(retailKeyHex.filter { $0.isHexDigit }.count)/32")
                            .foregroundStyle(accent).fontWeight(.semibold)
                    }
                    SecureField("32 hex characters", text: $retailKeyHex)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.footnote, design: .monospaced))
                        .padding(12)
                        .background(Color.white.opacity(0.08),
                                    in: RoundedRectangle(cornerRadius: 12))
                }
            }
            sectionLabel("BRING-UP")
            glass {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 12) {
                        iconTile("bandage.fill")
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Weak stubs").font(.headline)
                            Text("Log + return 0 instead of aborting")
                                .font(.subheadline).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Toggle("", isOn: $weakStubs).labelsHidden()
                            .tint(accent)
                    }
                    Text("Bring-up only. A boot under weak stubs is not "
                         + "proof a game runs — loud stubs stay default.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            sectionLabel("STORAGE")
            glass {
                VStack(spacing: 10) {
                    HStack(spacing: 12) {
                        iconTile("internaldrive.fill")
                        Text("Free space").font(.headline)
                        Spacer()
                        Text(storageText).foregroundStyle(.secondary)
                    }
                    ProgressView(value: storageUsedFraction).tint(accent)
                }
            }
            sectionLabel("ABOUT")
            glass {
                VStack(spacing: 0) {
                    settingRow("info.circle.fill", "Version",
                               "\(version) (\(buildNumber))")
                    Divider().overlay(Color.white.opacity(0.12)).padding(.leading, 52)
                    ShareLink(item: LogStore.fileURL) {
                        HStack(spacing: 12) {
                            iconTile("doc.text.fill")
                            Text("Logs").font(.headline).foregroundStyle(.white)
                            Spacer()
                            Text("Share").foregroundStyle(.secondary)
                            Image(systemName: "square.and.arrow.up")
                                .font(.caption).foregroundStyle(accent)
                        }
                        .padding(.vertical, 10)
                    }
                    Divider().overlay(Color.white.opacity(0.12)).padding(.leading, 52)
                    Link(destination: URL(string: "https://github.com/Lazurass")!) {
                        HStack(spacing: 12) {
                            AsyncImage(url: URL(string: "https://github.com/Lazurass.png")) { image in
                                image.resizable().scaledToFill()
                            } placeholder: {
                                ZStack {
                                    Circle().fill(accent.opacity(0.25))
                                    Image(systemName: "person.fill")
                                        .foregroundStyle(accent)
                                }
                            }
                            .frame(width: 46, height: 46)
                            .clipShape(Circle())
                            .overlay(Circle().stroke(accent.opacity(0.6),
                                                     lineWidth: 2))
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Lazurass").font(.headline)
                                    .foregroundStyle(.white)
                                Text("github.com/Lazurass")
                                    .font(.subheadline).foregroundStyle(.secondary)
                            }
                            Spacer()
                            Image(systemName: "arrow.up.right")
                                .font(.caption).fontWeight(.bold)
                                .foregroundStyle(accent)
                        }
                        .padding(.vertical, 10)
                    }
                }
            }
            Text("AppleX360 — recomp, not emu. Not affiliated with Microsoft.")
                .font(.footnote).foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .center)
        }
    }

    private func sectionLabel(_ text: String) -> some View {
        Text(text).font(.caption).fontWeight(.bold).tracking(2)
            .foregroundStyle(.secondary).padding(.leading, 6)
    }

    private func iconTile(_ symbol: String) -> some View {
        ZStack {
            RoundedRectangle(cornerRadius: 10).fill(accent.opacity(0.22))
                .frame(width: 40, height: 40)
            Image(systemName: symbol).foregroundStyle(accent)
        }
    }

    private func settingRow(_ symbol: String, _ title: String,
                            _ value: String) -> some View {
        HStack(spacing: 12) {
            iconTile(symbol)
            Text(title).font(.headline)
            Spacer()
            Text(value).foregroundStyle(.secondary)
        }
        .padding(.vertical, 10)
    }

    private var storageValues: (free: Int64, total: Int64) {
        let attrs = try? FileManager.default.attributesOfFileSystem(
            forPath: NSHomeDirectory())
        let free = (attrs?[.systemFreeSize] as? NSNumber)?.int64Value ?? 0
        let total = (attrs?[.systemSize] as? NSNumber)?.int64Value ?? 0
        return (free, total)
    }

    private var storageText: String {
        let v = storageValues
        let fmt = ByteCountFormatter()
        fmt.countStyle = .file
        return "\(fmt.string(fromByteCount: v.free)) free of \(fmt.string(fromByteCount: v.total))"
    }

    private var storageUsedFraction: Double {
        let v = storageValues
        guard v.total > 0 else { return 0 }
        return Double(v.total - v.free) / Double(v.total)
    }

    private var version: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.1.0"
    }

    private var buildNumber: String {
        Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"
    }

    // MARK: - actions

    /// Main-thread only. Display log is capped so the Text view
    /// stays cheap to render; full history is in LogStore.
    private func appendLog(_ line: String) {
        log += (log.isEmpty ? "" : "\n") + line
        if log.count > 24_000 { log = String(log.suffix(20_000)) }
        LogStore.append(line)
    }

    private func inspect(_ url: URL) {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        stageState = [:]
        status = "Inspecting"
        pickedName = url.lastPathComponent
        pickedURL = url
        do {
            let result = try DumpInspector.inspect(url: url)
            pickedKind = result.kind
            if !dumps.contains(where: { $0.name == url.lastPathComponent }) {
                dumps.append((url.lastPathComponent, result.kind, url))
            }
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
        guard !building else { return }
        guard let kind = pickedKind else {
            appendLog("[build] Pick a dump first from Home or Library.")
            picking = true
            return
        }
        guard kind != "unknown" else {
            appendLog("[build] STOP: unrecognized dump.")
            return
        }
        building = true
        status = "Building"
        if kind == "xex2" {
            stageState[1] = "done"
            appendLog("[extract] bare XEX: nothing to extract")
            stageState[2] = "stop"
            appendLog("[verify] STOP: no exact profile matched yet. Unknown builds are never guessed.")
            appendLog("[build] Pipeline stopped honestly — next stages not built yet. No fake build.")
            status = "Stopped"
            building = false
            return
        }
        guard kind == "xgd-image", let url = pickedURL else {
            stageState[1] = "stop"
            appendLog("[extract] STOP: extraction from \(kind) not built yet (GOD unpack next).")
            appendLog("[build] Pipeline stopped honestly — decrypt/lift/compile are not built yet. No fake build.")
            status = "Stopped"
            building = false
            return
        }
        let keyHex = retailKeyHex
        let weak = weakStubs
        appendLog("[extract] walking XDVDFS…")
        // Whole pipeline OFF the main thread. Only tiny log/stage
        // updates hop back, so the UI (and spinner) stays alive
        // while 55k functions translate.
        Task.detached(priority: .userInitiated) {
            func uiLog(_ line: String) async {
                await MainActor.run { appendLog(line) }
            }
            func uiStage(_ index: Int, _ state: String) async {
                await MainActor.run { stageState[index] = state }
            }
            func finish() async {
                await MainActor.run {
                    status = "Stopped"
                    building = false
                }
            }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            do {
                let result = try DumpExtractor.extractAll(url: url) {
                    done, total, bytesDone, _ in
                    DispatchQueue.main.async {
                        appendLog("[extract] \(done)/\(total) files (\(bytesDone) bytes)…")
                    }
                }
                await uiStage(1, "done")
                await uiLog("[extract] game data extracted: \(result.files) files, \(result.bytes) bytes -> extracted/game (skipped \(result.skipped)); will be packaged into GameData/ in the IPA")
                await uiLog("[extract] default.xex (\(result.xexBytes) bytes) extracted")
                await uiLog("[verify] default.xex sha256=\(result.sha256)")
                guard let profile = Profiles.match(sha256: result.sha256) else {
                    await uiStage(2, "stop")
                    await uiLog("[verify] STOP: no exact profile for this hash yet. Send this log to make one.")
                    await uiLog("[build] Pipeline stopped honestly — next stages not built yet. No fake build.")
                    await finish()
                    return
                }
                await uiStage(2, "done")
                await uiLog("[verify] exact profile matched: \(profile.title) (\(profile.region))")
                await uiLog("[profile] furthest-stage=\(profile.furthestStage) hints=\(profile.hintsFile ?? "none")")
                var titleIDHex = "00000000"
                var entryPoint: UInt32 = 0
                var imageBase: UInt32 = 0
                do {
                    let info = try XexInfo.parse(url: XexInfo.extractedXexURL())
                    titleIDHex = String(format: "%08X", info.titleID)
                    entryPoint = info.entryPoint
                    imageBase = info.imageBase
                    await uiLog("[decrypt] XEX2 flags=0x\(String(info.moduleFlags, radix: 16)) header=\(info.headerSize) security@\(info.securityOffset) optional=\(info.optionalHeaders.count)")
                    await uiLog("[decrypt] entry=0x\(String(info.entryPoint, radix: 16)) base=0x\(String(info.imageBase, radix: 16)) title=\(String(format: "%08X", info.titleID))")
                    await uiLog("[decrypt] encryption=\(info.encryption) compression=\(info.compression) image=\(info.imageSize) load=0x\(String(info.loadAddress, radix: 16)) pages=\(info.pageDescriptors)")
                } catch {
                    await uiLog("[decrypt] header parse failed: \(error.localizedDescription)")
                }
                await uiStage(3, "stop")
                guard keyHex.filter({ $0.isHexDigit }).count == 32 else {
                    await uiLog("[decrypt] STOP: set retail key in Settings > Decrypt")
                    await uiLog("[build] Pipeline stopped honestly — next stages not built yet. No fake build.")
                    await finish()
                    return
                }
                do {
                    let xexData = try Data(contentsOf: XexInfo.extractedXexURL())
                    let peData = try Decryptor.unpack(xex: xexData, retailKeyHex: keyHex)
                    let peURL = XexInfo.extractedXexURL().deletingLastPathComponent()
                        .appendingPathComponent("basefile.pe")
                    try peData.write(to: peURL)
                    let magic = peData.prefix(2).map { String(format: "%02X", $0) }.joined()
                    await uiLog("[decrypt] unpacked basefile.pe \(peData.count) bytes magic=\(magic)")
                    guard magic == "4D5A" else {
                        await uiLog("[decrypt] STOP: no MZ, wrong key or layout")
                        await uiLog("[build] Pipeline stopped honestly — next stages not built yet. No fake build.")
                        await finish()
                        return
                    }
                    await uiStage(3, "done")
                    await uiLog("[decrypt] MZ PE confirmed — decrypt done")
                    if let pe = try? PeInfo.parse(url: peURL) {
                        await uiLog("[lift] PE machine=0x\(String(pe.machine, radix: 16)) sections=\(pe.sectionCount) entryRVA=0x\(String(pe.entryRVA, radix: 16)) base=0x\(String(pe.imageBase, radix: 16))")
                        await uiLog("[lift] " + pe.sections.map { "\($0.name)@0x\(String($0.virtualAddress, radix: 16)) \($0.virtualSize)" }.joined(separator: " "))
                        if let text = pe.sections.first(where: { $0.name == ".text" }) {
                            let start = Int(text.rawPointer)
                            let end = min(start + Int(text.rawSize), peData.count)
                            var blr = 0, branches = 0, words = 0
                            var ops: [UInt32: Int] = [:]
                            var i = start
                            while i + 4 <= end {
                                let w = UInt32(peData[i]) << 24 | UInt32(peData[i + 1]) << 16
                                    | UInt32(peData[i + 2]) << 8 | UInt32(peData[i + 3])
                                if w == 0x4E800020 { blr += 1 }
                                if w >> 26 == 18 { branches += 1 }
                                ops[w >> 26, default: 0] += 1
                                words += 1; i += 4
                            }
                            await uiLog("[lift] .text words=\(words) blr=\(blr) branches=\(branches)")
                            let top = ops.sorted { $0.value > $1.value }.prefix(12)
                            await uiLog("[lift] opcodes " + top.map { "\($0.key):\($0.value)" }.joined(separator: " "))
                            let known: Set<UInt32> = [4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15, 16, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63]
                            let covered = ops.filter { known.contains($0.key) }.values.reduce(0, +)
                            await uiLog("[lift] decoder primary-opcode coverage \(covered * 100 / max(words, 1))%")
                        }
                        if let report = Lifter.analyze(url: peURL, info: pe) {
                            await uiLog("[lift] .pdata entries=\(report.pdataEntries) functions discovered=\(report.functions) skipped=\(report.skipped)")
                            await uiLog("[lift] instructions=\(report.instructions) decoder primary-opcode coverage \(report.coveragePercent)%")
                        }
                        await uiLog("[lift] translating all functions off-main, progress every 5000…")
                        let translated = Translator.translate(url: peURL, info: pe) { done, total, phase in
                            DispatchQueue.main.async {
                                appendLog("[lift] \(phase) \(done)/\(total) functions")
                            }
                        }
                        if let translated {
                            await uiLog("[lift] translated ALL \(translated.functions) functions, \(translated.instructions) instructions, \(translated.unimplemented) unimplemented, coverage \(translated.coveragePercent)% -> lifted.h + \(translated.chunks) chunks lifted-0.c..lifted-\(translated.chunks - 1).c (\(translated.bytes) bytes)")
                            await uiLog("[lift] entry points \(translated.entryPoints) lifted from branch targets; stubs left interior=\(translated.unresolvedInterior) gap=\(translated.unresolvedGap) outside=\(translated.unresolvedOutside)")
                            await uiLog("[lift] padding \(translated.paddingWords) zero words skipped; traps \(translated.trapInstructions) nop-logged; segment/MSR state in context; emission units \(translated.units)")
                            if !translated.topUnimplemented.isEmpty {
                                await uiLog("[lift] top unimplemented " + translated.topUnimplemented.map { "\($0.name):\($0.count)" }.joined(separator: " "))
                            }
                            // Lift is genuinely complete only at 0
                            // unimplemented; otherwise orange stop.
                            // Compile stays orange: the ARM64
                            // backend emits arm64.o, but
                            // unsupported instructions and the
                            // unlinked runtime/HLE remain.
                            await uiStage(4, translated.unimplemented == 0 ? "done" : "stop")
                            let libraries = Hle.parseImports(
                                xexURL: XexInfo.extractedXexURL(),
                                peData: peData, pe: pe)
                            var hle: Hle.Result? = nil
                            if libraries.isEmpty {
                                await uiLog("[hle] no import libraries parsed (0x103FF missing/malformed)")
                            } else {
                                for library in libraries {
                                    let fns = library.imports.filter { $0.isFunction }.count
                                    await uiLog("[hle] import \(library.name) v\(Hle.versionString(library.version)): \(library.imports.count) imports (\(fns) functions, \(library.imports.count - fns) variables) ordinals \(library.imports.prefix(20).map { String($0.ordinal) }.joined(separator: ","))\(library.imports.count > 20 ? ",…" : "")")
                                }
                                hle = Hle.generate(libraries: libraries,
                                                   weakStubs: weak)
                                if let hle {
                                    await uiLog("[hle] hle.c \(hle.hleBytes) bytes: \(hle.implementedImports)/\(hle.functionImports) real HLE (memory/threads/file/content-saves/Win32/crypto/XAM-local/offline-net/GPU-CP+draw/fetch+uniforms+EDRAM-state+viewport/scissor+MRT/cull/alpha/sampler) + \(hle.functionImports - hle.implementedImports) \(weak ? "weak" : "loud") stubs + \(hle.variableImports) variable imports (slots patched at boot)")
                                    await uiLog("[hle] loud stubs: \(hle.loudStubs.isEmpty ? "none" : hle.loudStubs.joined(separator: ", "))")
                                } else {
                                    await uiLog("[hle] hle.c generation failed")
                                }
                            }
                            var runtimeOK = false
                            if let runtime = GuestRuntime.generate(info: pe, translated: translated, hle: hle, weakStubs: weak) {
                                runtimeOK = true
                                await uiLog("[compile] runtime.c \(runtime.runtimeBytes) bytes: guest memory + crash diag + \(runtime.dispatchEntries) dispatch entries + \(runtime.unresolvedStubs) \(weak ? "weak" : "loud") kernel/missing stubs")
                                await uiLog("[compile] manifest ready -> compile-manifest.json (\(runtime.manifestBytes) bytes, \(translated.chunks) chunks + runtime.c + hle.c)")
                            } else {
                                await uiLog("[compile] runtime/manifest generation failed")
                            }
                            // Direct ARM64 backend (no clang on
                            // iOS): PPC -> AArch64 machine code ->
                            // arm64.o + arm64-manifest.json.
                            // Integer+FPU+VMX128; unsupported
                            // instructions emit BRK. Then the
                            // on-device linker (GuestLinker,
                            // docs/LINK.md Build B) patches arm64.o
                            // into GuestCode.dylib with zero
                            // undefined symbols. Compile stays
                            // orange either way — linked is not
                            // boot-proven, playable:false until a
                            // signed guest boots to its first
                            // stub/crash-diag line.
                            // Link expectation (beta-100): at
                            // unsupported == 0 the package MUST
                            // contain GuestCode.dylib + imports;
                            // a link/import failure stops the
                            // package instead of silently
                            // downgrading to export-only.
                            var linkExpected = false
                            var guestCodeLinked = false
                            var importsWritten = false
                            GuestLinker.clearStaleOutputs()
                            if entryPoint == 0 {
                                entryPoint = UInt32(
                                    truncatingIfNeeded:
                                        pe.imageBase
                                        + UInt64(pe.entryRVA))
                            }
                            if imageBase == 0 {
                                imageBase = UInt32(
                                    truncatingIfNeeded: pe.imageBase)
                            }
                            if let arm64 = Arm64Backend.compile(
                                url: peURL, info: pe,
                                translated: translated) {
                                await uiLog("[compile] ARM64 backend: \(arm64.supported)/\(arm64.instructions) instructions native (\(arm64.percent)%), \(arm64.unsupported) unsupported -> arm64.o (\(arm64.objectBytes) bytes) + arm64-manifest.json")
                                if arm64.gapFunctions > 0 {
                                    await uiLog("[compile] gap leaf bodies: \(arm64.gapFunctions) bodies / \(arm64.gapEntries) entries (no .pdata), \(arm64.gapUnsupported) unsupported in gap tails (BRK if executed, not link-blocking)")
                                }
                                if !arm64.topUnsupported.isEmpty {
                                    await uiLog("[compile] top unsupported " + arm64.topUnsupported.map { "\($0.name):\($0.count)" }.joined(separator: " "))
                                }
                                linkExpected = arm64.unsupported == 0
                                await uiLog("[link] proof: \(arm64.relocations) relocs, \(arm64.resolvedRelocations) resolved internal, \(arm64.externalSubSymbols) external sub symbols, \(arm64.runtimeHookRelocations) runtime-hook relocs, text \(arm64.textBytes) bytes, max branch delta \(arm64.maxBranchDelta) bytes, out-of-range \(arm64.outOfRangeRelocations) (docs/LINK.md)")
                                if arm64.unsupported > 0 {
                                    await uiLog("[link] SKIPPED: \(arm64.unsupported) unsupported instructions — GuestCode.dylib not linked, BRK traps must not ship as linked code; package will be export-only")
                                    await uiLog("[compile] Compile stays orange: \(arm64.unsupported) instructions not native yet — arm64.o is not a playable build. No fake green.")
                                } else {
                                    switch GuestLinker.link(
                                        entry: entryPoint,
                                        imageBase: imageBase) {
                                    case .linked(let linked):
                                        guestCodeLinked = true
                                        await uiLog("[link] GuestCode.dylib linked: \(linked.dylibBytes) bytes, dispatch \(linked.dispatchCount), external stubs \(linked.externalStubs), relocs patched \(linked.relocsPatched), trampolines \(linked.trampolines) in \(linked.trampolineIslands) islands, range_bodies=\(linked.rangeBodies) dispatch_format_version=2, max branch delta \(linked.maxBranchDelta) — zero undefined symbols, parse-back verified")
                                        await uiLog("[compile] Compile stays orange: linked but not boot-proven — playable:false until the signed guest boots to its first stub/crash-diag line. No fake green.")
                                    case .failed(let reason):
                                        await uiLog("[link] FAILED: \(reason) — no GuestCode.dylib, package will be export-only")
                                        await uiLog("[compile] Compile stays orange: link failed — arm64.o alone is not a playable build. No fake green.")
                                    }
                                }
                            } else {
                                await uiLog("[compile] ARM64 backend failed: no functions discovered or write failed")
                                await uiLog("[link] SKIPPED: no arm64.o — no GuestCode.dylib, package will be export-only")
                            }
                            // imports.bin for the guest runtime
                            // (docs/LINK.md format), from the HLE
                            // import parse; packaged into
                            // GameData/imports.bin when present.
                            if let hle {
                                let records = hle.libraries.flatMap {
                                    library in
                                    library.imports.map {
                                        GuestLinker.ImportRecord(
                                            thunk: $0.thunkAddress,
                                            ordinal: $0.ordinal,
                                            name: $0.name,
                                            library: library.name,
                                            isFunction: $0.isFunction,
                                            valueAddress: $0.valueAddress)
                                    }
                                }
                                if let count = GuestLinker
                                    .writeImportsBin(records: records) {
                                    importsWritten = true
                                    await uiLog("[link] imports.bin: \(count) imports (\(hle.functionImports) functions, \(hle.variableImports) variables) -> Documents/imports.bin")
                                } else {
                                    await uiLog("[link] imports.bin write FAILED — package will have no import table")
                                }
                            } else {
                                await uiLog("[link] imports.bin skipped: no HLE result — package will have no import table")
                            }
                            await uiStage(5, "stop")
                            if runtimeOK {
                                await uiLog("[export] bundling compile export (hashing chunks)…")
                                if let bundle = ExportBundle.generate(profile: profile, titleID: titleIDHex, translated: translated, hle: hle) {
                                    await uiLog("[export] bundle ready -> Files/AppleX360/\(bundle.folderName) (\(bundle.files) files, \(bundle.bytes) bytes, SHA-256 per file)")
                                    await uiLog("[export] Mac/CI: sh tools/package_guest_ipa.sh --export \(bundle.folderName) --out Guest-unsigned.ipa")
                                } else {
                                    await uiLog("[export] bundle failed: a source file is missing — no partial bundle")
                                }
                            }
                            // On-device packaging (iBuilder
                            // exported-player strategy): prebuilt
                            // guest template + GameData + manifest
                            // (+ Frameworks/GuestCode.dylib and
                            // GameData/imports.bin when the link
                            // produced them) -> unsigned IPA,
                            // atomic + verified. Compile stays
                            // orange (linked != boot-proven); IPA
                            // is stamped playable:false,
                            // adhoc-export.
                            if linkExpected
                                && (!guestCodeLinked
                                    || !importsWritten) {
                                await uiStage(6, "stop")
                                await uiLog("[package] STOP: link expected (unsupported == 0) but GuestCode.dylib linked=\(guestCodeLinked) importsWritten=\(importsWritten) — refusing to package an IPA missing guest code. Fix the [link] failure above; no export-only downgrade.")
                            } else {
                            await uiLog("[package] starting on-device packaging (\(result.files) extracted game files, \(result.bytes) bytes)…")
                            switch OnDevicePackage.package(
                                profile: profile, titleID: titleIDHex,
                                translated: translated, hle: hle,
                                progress: { line in
                                    // Called on the packaging
                                    // (background) thread; hop
                                    // to main like [extract].
                                    DispatchQueue.main.async {
                                        appendLog(line)
                                    }
                                }) {
                            case .packaged(let fileName, let bytes,
                                           let digest, let linked,
                                           let gameFiles, let gameBytes):
                                await uiStage(6, "done")
                                await uiLog("[package] on-device unsigned IPA ready -> Files/AppleX360/\(fileName) (\(bytes) bytes, sha256 \(digest.prefix(16))…)")
                                await uiLog("[package] IPA contains \(gameFiles) game files, \(gameBytes) bytes in GameData/")
                                if linked {
                                    await uiLog("[package] contains linked guest code (Frameworks/GuestCode.dylib, adhoc-export, playable:false, not boot-proven): sign externally incl. the nested dylib, keep both entitlements.")
                                } else {
                                    await uiLog("[package] export-only, no linked guest code (adhoc-export, playable:false): sign externally, keep both entitlements.")
                                }
                            case .noTemplate:
                                await uiStage(6, "stop")
                                await uiLog("[package] STOP: no guest template embedded in this build — CI must run tools/embed_guest_template.sh (docs/PACKAGE.md); Mac/CI route: tools/package_guest_ipa.sh. No fake build.")
                            case .failed(let reason):
                                await uiStage(6, "stop")
                                await uiLog("[package] STOP: on-device packaging failed (\(reason)). No fake build.")
                            }
                            }
                        } else {
                            await uiLog("[lift] translator failed: no functions discovered")
                            await uiStage(4, "stop")
                            await uiLog("[lift] STOP: compile/runtime not built yet")
                        }
                    }
                } catch {
                    await uiLog("[decrypt] STOP: unpack failed \(error)")
                }
                await uiLog("[build] Pipeline stopped honestly — next stages not built yet. No fake build.")
                await finish()
            } catch {
                await uiStage(1, "stop")
                await uiLog("[extract] STOP: \(error.localizedDescription)")
                await finish()
            }
        }
    }
}

// rebuild
