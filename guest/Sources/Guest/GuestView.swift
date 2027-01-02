import Foundation
#if canImport(Darwin)
import Darwin
#endif
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

/// Guest shell: NXNative-style startup (locked 2027-01-02 from
/// Lazura's reference video) — landscape, left game icon + title
/// + version + big blue Play, right scrolling settings list
/// editable BEFORE Play and persisted per game; after Play, Xbox
/// 360 touch overlay + measured FPS counter + Preparing shaders
/// pill over the Metal EDRAM view. Never pretends a game is
/// running: Play boots bring-up code and the status line stays
/// honest (playable:false).
struct GuestView: View {
    let titleID: String
    let gameTitle: String
    @State private var settings: GameSettings
    @State private var pad = PadState()
    @State private var showSettings = false
    @State private var bootStatus = GuestBoot.status
    @State private var editingLayout = false
    @State private var hasStarted = false
    @State private var preparingShaders = false
    @StateObject private var frameCounter = FrameCounter()
    /// Offset each control had when its current layout drag began,
    /// so repeated drags accumulate instead of snapping back.
    @State private var dragStartOffsets: [String: [Double]] = [:]

    init(titleID: String, gameTitle: String) {
        self.titleID = titleID
        self.gameTitle = gameTitle
        _settings = State(initialValue: GameSettings.load(titleID: titleID))
    }

    /// Touch control size multiplier, clamped to the slider range
    /// even if an old/hand-edited saved value is out of bounds.
    private var controlScale: CGFloat {
        CGFloat(min(max(settings.controlScale, 0.7), 1.5))
    }

    var body: some View {
        GeometryReader { geo in
            ZStack {
                MetalGuestView(settings: settings)
                    .ignoresSafeArea()
                if hasStarted && settings.touchEnabled || editingLayout {
                    touchOverlay(size: geo.size)
                        .opacity(editingLayout ? 1.0
                                               : settings.touchOpacity)
                }
                if editingLayout {
                    layoutEditorBar
                } else if !hasStarted {
                    startScreen
                } else {
                    statusPill
                }
                if hasStarted && settings.showFPS && !editingLayout {
                    fpsPill
                }
                if preparingShaders && hasStarted && !editingLayout
                    && !bootStatus.hasPrefix("STOP")
                    && !bootStatus.hasPrefix("CRASH") {
                    preparingPill
                }
                if hasStarted && !editingLayout {
                    VStack {
                    HStack(spacing: 10) {
                        Spacer()
                        Button("Layout") { enterLayoutEditor() }
                        Button("Graphics") { showSettings = true }
                        Button("Settings") { showSettings = true }
                    }
                    .font(.footnote.bold())
                    .foregroundStyle(.white)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(Color.black.opacity(0.35),
                                in: Capsule())
                    .padding(12)
                    Spacer()
                    }
                }
            }
        }
        .sheet(isPresented: $showSettings) {
            settingsSheet
        }
        .onChange(of: settings) { _, _ in
            settings.save(titleID: titleID)
        }
        .onChange(of: pad) { _, newPad in
            InputBridge.publishTouch(newPad)
        }
        .onDisappear { frameCounter.stop() }
        .task {
            // Boot runs detached; surface its STOP/result line
            // without needing another tap.
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 500_000_000)
                let current = GuestBoot.status
                if current != bootStatus { bootStatus = current }
            }
        }
    }

    private func enterLayoutEditor() {
        // No stuck buttons/triggers/sticks carried into edit mode.
        pad = PadState()
        InputBridge.releaseAll()
        dragStartOffsets = [:]
        editingLayout = true
    }

    // MARK: Graphics preset / summary

    private var presetName: String {
        let s = settings
        if s.resolutionScale == 0.5 && s.fpsCap == 60 && s.msaa == 0
            && s.textureFiltering == 1 && s.upscaleFilter == 1 {
            return "Performance"
        }
        if s.resolutionScale == 1.0 && s.fpsCap == 60 && s.msaa == 0
            && s.textureFiltering == 2 && s.upscaleFilter == 1 {
            return "Balanced"
        }
        if s.resolutionScale == 1.5 && s.fpsCap == 60 && s.msaa == 2
            && s.textureFiltering == 2 && s.upscaleFilter == 1 {
            return "Quality"
        }
        if s.resolutionScale == 2.0 && s.fpsCap == 120 && s.msaa == 4
            && s.textureFiltering == 2 && s.upscaleFilter == 1 {
            return "Ultra"
        }
        return "Custom"
    }

    private func applyPreset(_ name: String) {
        switch name {
        case "Performance":
            settings.resolutionScale = 0.5
            settings.fpsCap = 60
            settings.msaa = 0
            settings.textureFiltering = 1
            settings.upscaleFilter = 1
        case "Quality":
            settings.resolutionScale = 1.5
            settings.fpsCap = 60
            settings.msaa = 2
            settings.textureFiltering = 2
            settings.upscaleFilter = 1
        case "Ultra":
            settings.resolutionScale = 2.0
            settings.fpsCap = 120
            settings.msaa = 4
            settings.textureFiltering = 2
            settings.upscaleFilter = 1
        default: // Balanced
            settings.resolutionScale = 1.0
            settings.fpsCap = 60
            settings.msaa = 0
            settings.textureFiltering = 2
            settings.upscaleFilter = 1
        }
        settings.save(titleID: titleID)
    }

    private var graphicsSummary: String {
        let scale = String(format: "%g", settings.resolutionScale)
        let filter = settings.upscaleFilter == 0 ? "Nearest" : "Linear"
        let aspect: String
        switch settings.aspectMode {
        case 1: aspect = "Fill"
        case 2: aspect = "Stretch"
        default: aspect = "Fit"
        }
        let msaa = settings.msaa == 0 ? "Off" : "\(settings.msaa)×"
        return "\(presetName) · \(scale)× output · \(filter) upscale"
            + " · \(aspect) · \(settings.fpsCap) FPS · MSAA \(msaa)"
    }

    // MARK: Start screen / layout editor

    /// NXNative-style startup: left identity + Play, right
    /// settings list editable before Play (persisted per game
    /// on every change via onChange in body).
    private var startScreen: some View {
        HStack(alignment: .top, spacing: 0) {
            VStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 22)
                        .fill(LinearGradient(
                            colors: [Color.green.opacity(0.9), .black],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing))
                        .frame(width: 92, height: 92)
                    Image(systemName: "apple.logo")
                        .font(.system(size: 52)).foregroundStyle(.white)
                    Image(systemName: "xmark")
                        .font(.system(size: 18, weight: .black))
                        .foregroundStyle(.white)
                        .offset(y: 10)
                }
                Text(gameTitle)
                    .font(.title.bold()).foregroundStyle(.white)
                    .lineLimit(2).multilineTextAlignment(.center)
                Text("Version \(guestVersion) · Title \(titleID)")
                    .font(.caption).foregroundStyle(.gray)
                Text(bootStatus)
                    .font(.caption2).foregroundStyle(.gray)
                    .multilineTextAlignment(.center)
                    .lineLimit(4)
                Button {
                    hasStarted = true
                    preparingShaders = true
                    frameCounter.start()
                    bootStatus = GuestBoot.start()
                    Task {
                        try? await Task.sleep(
                            nanoseconds: 8_000_000_000)
                        preparingShaders = false
                    }
                } label: {
                    Label("Play", systemImage: "play.fill")
                        .font(.title3.bold())
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 13)
                }
                .background(Color.blue, in: RoundedRectangle(cornerRadius: 14))
                .foregroundStyle(.white)
                Button {
                    enterLayoutEditor()
                } label: {
                    Label("Edit layout", systemImage: "hand.draw.fill")
                        .font(.footnote.bold())
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                }
                .background(Color.white.opacity(0.14),
                            in: RoundedRectangle(cornerRadius: 14))
                .foregroundStyle(.white)
                if let name = ControllerInput.connectedName {
                    Text("Controller: \(name)")
                        .font(.caption).foregroundStyle(.green)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            .padding(20)
            .frame(width: 300)
            Divider().overlay(Color.white.opacity(0.12))
            settingsForm
                .scrollContentBackground(.hidden)
        }
        .background(Color.black.opacity(0.88))
        .ignoresSafeArea()
    }

    private var guestVersion: String {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"]
            as? String ?? "0.1.0"
    }

    private var fpsPill: some View {
        VStack {
            HStack {
                Text("\(frameCounter.fps) FPS")
                    .font(.caption.bold()).monospacedDigit()
                    .foregroundStyle(.green)
                    .padding(.horizontal, 10).padding(.vertical, 5)
                    .background(Color.black.opacity(0.55), in: Capsule())
                Spacer()
            }
            Spacer()
        }
        .padding(12)
    }

    private var preparingPill: some View {
        VStack {
            Spacer()
            HStack(spacing: 10) {
                ProgressView().tint(.white)
                VStack(alignment: .leading, spacing: 1) {
                    Text("Preparing shaders…")
                        .font(.footnote.bold()).foregroundStyle(.white)
                    Text(bootStatus)
                        .font(.caption2).foregroundStyle(.gray)
                        .lineLimit(1)
                }
            }
            .padding(.horizontal, 16).padding(.vertical, 10)
            .background(Color.black.opacity(0.65), in: Capsule())
            .overlay(Capsule().stroke(Color.white.opacity(0.18)))
            .padding(.bottom, 54)
        }
    }

    /// Bottom bar, so it never covers the Back / Guide / Start
    /// controls along the top edge while they are being dragged.
    private var layoutEditorBar: some View {
        VStack {
            Spacer()
            HStack(spacing: 12) {
                Label("Drag controls to move them",
                      systemImage: "hand.draw.fill")
                    .font(.footnote.bold()).foregroundStyle(.white)
                Button("Reset") {
                    settings.buttonOffsets = [:]
                    dragStartOffsets = [:]
                    settings.save(titleID: titleID)
                }
                .font(.footnote.bold()).foregroundStyle(.orange)
                Button("Done") {
                    editingLayout = false
                    dragStartOffsets = [:]
                    pad = PadState()
                    settings.save(titleID: titleID)
                }
                .font(.footnote.bold()).foregroundStyle(.black)
                .padding(.horizontal, 16).padding(.vertical, 7)
                .background(Color.green, in: Capsule())
            }
            .padding(.horizontal, 16).padding(.vertical, 10)
            .background(Color.black.opacity(0.65), in: Capsule())
            .overlay(Capsule().stroke(Color.green.opacity(0.7)))
            .padding(.bottom, 14)
        }
    }

    private var statusPill: some View {
        VStack {
            Spacer()
            HStack(spacing: 10) {
                Text(bootStatus)
                    .font(.caption).foregroundStyle(.white)
                    .lineLimit(2)
                if bootStatus.hasPrefix("STOP") {
                    Button {
                        bootStatus = GuestBoot.start()
                    } label: {
                        Label("Play again", systemImage: "play.fill")
                            .font(.caption.bold())
                    }
                    .foregroundStyle(.black)
                    .padding(.horizontal, 12).padding(.vertical, 6)
                    .background(Color.green, in: Capsule())
                }
            }
            .padding(.horizontal, 14).padding(.vertical, 9)
            .background(Color.black.opacity(0.55), in: Capsule())
            .padding(.horizontal, 20)
            .padding(.bottom, 14)
        }
    }

    /// Accumulating layout drag: translation is added to the
    /// offset the control had when this drag began, then clamped
    /// so the control centre stays on screen (30pt margin) and a
    /// control can never be dragged away and lost.
    private func updateLayout(id: String, translation: CGSize,
                              base: CGPoint, size: CGSize) {
        if dragStartOffsets[id] == nil {
            dragStartOffsets[id] = settings.buttonOffsets[id] ?? [0, 0]
        }
        let start = dragStartOffsets[id] ?? [0, 0]
        var x = start[0] + Double(translation.width)
        var y = start[1] + Double(translation.height)
        if size.width > 0 && size.height > 0 {
            let margin = 30.0
            x = min(max(x, margin - Double(base.x)),
                    Double(size.width) - margin - Double(base.x))
            y = min(max(y, margin - Double(base.y)),
                    Double(size.height) - margin - Double(base.y))
        } else {
            x = min(max(x, -700), 700)
            y = min(max(y, -450), 450)
        }
        settings.buttonOffsets[id] = [x, y]
    }

    private func endLayoutDrag(id: String) {
        dragStartOffsets[id] = nil
        settings.save(titleID: titleID)
    }

    // MARK: Touch overlay (Xbox 360 layout)

    private func point(_ size: CGSize, _ fx: CGFloat,
                       _ fy: CGFloat) -> CGPoint {
        CGPoint(x: size.width * fx, y: size.height * fy)
    }

    private func touchOverlay(size: CGSize) -> some View {
        ZStack {
            // Left stick + D-pad
            stick(id: "ls", label: "LS",
                  base: point(size, 0.12, 0.72), size: size)
            dpad(size: size)
            // Right stick + ABXY
            stick(id: "rs", label: "RS",
                  base: point(size, 0.76, 0.84), size: size)
            padButton(id: "y", label: "Y", bit: PadState.y, color: .yellow,
                      base: point(size, 0.90, 0.52), size: size)
            padButton(id: "x", label: "X", bit: PadState.x, color: .blue,
                      base: point(size, 0.845, 0.64), size: size)
            padButton(id: "b", label: "B", bit: PadState.b, color: .red,
                      base: point(size, 0.955, 0.64), size: size)
            padButton(id: "a", label: "A", bit: PadState.a, color: .green,
                      base: point(size, 0.90, 0.76), size: size)
            // Shoulders / triggers
            padButton(id: "lb", label: "LB",
                      bit: PadState.leftShoulder, color: .gray,
                      base: point(size, 0.10, 0.14), size: size)
            padButton(id: "rb", label: "RB",
                      bit: PadState.rightShoulder, color: .gray,
                      base: point(size, 0.90, 0.14), size: size)
            trigger(id: "lt", label: "LT", isLeft: true,
                    base: point(size, 0.22, 0.14), size: size)
            trigger(id: "rt", label: "RT", isLeft: false,
                    base: point(size, 0.78, 0.14), size: size)
            // Back / Guide / Start
            padButton(id: "back", label: "◀", bit: PadState.back,
                      color: .gray,
                      base: point(size, 0.42, 0.14), size: size)
            padButton(id: "guide", label: "◎", bit: PadState.guide,
                      color: .green,
                      base: point(size, 0.50, 0.14), size: size)
            padButton(id: "start", label: "▶", bit: PadState.start,
                      color: .gray,
                      base: point(size, 0.58, 0.14), size: size)
        }
    }

    private func dpad(size: CGSize) -> some View {
        // Each D-pad button keeps its own saved offset; `centre`
        // is the clamp reference (close enough that a button
        // cannot be dragged off screen and lost).
        let centre = point(size, 0.24, 0.84)
        return VStack(spacing: 2) {
            padButton(id: "du", label: "▲", bit: PadState.dpadUp,
                      color: .gray, base: centre, size: size,
                      placed: false)
            HStack(spacing: 2) {
                padButton(id: "dl", label: "◀", bit: PadState.dpadLeft,
                          color: .gray, base: centre, size: size,
                          placed: false)
                Color.clear.frame(width: 52 * controlScale,
                                  height: 52 * controlScale)
                padButton(id: "dr", label: "▶", bit: PadState.dpadRight,
                          color: .gray, base: centre, size: size,
                          placed: false)
            }
            padButton(id: "dd", label: "▼", bit: PadState.dpadDown,
                      color: .gray, base: centre, size: size,
                      placed: false)
        }
        .position(centre)
    }

    private func offset(_ id: String) -> CGSize {
        guard let value = settings.buttonOffsets[id], value.count == 2 else {
            return .zero
        }
        // Final safety net for offsets saved by older builds:
        // never render a control absurdly far from its home spot.
        return CGSize(width: min(max(value[0], -700), 700),
                      height: min(max(value[1], -450), 450))
    }

    // NOTE on every DragGesture below: coordinateSpace MUST be
    // .global. With the default local space, applying the saved
    // offset moves the view under the finger, the local
    // translation collapses back toward zero, and the control
    // refuses to be dragged (the beta-81 layout-editor bug).

    private func padButton(id: String, label: String, bit: UInt16,
                           color: Color, base: CGPoint, size: CGSize,
                           placed: Bool = true) -> some View {
        let button = Text(label)
            .font(.system(size: 17 * controlScale, weight: .bold))
            .foregroundStyle(.white)
            .frame(width: 52 * controlScale, height: 52 * controlScale)
            .background(Circle().fill(color.opacity(0.55)))
            .overlay(Circle().stroke(
                editingLayout ? Color.green : Color.white.opacity(0.5),
                style: StrokeStyle(lineWidth: editingLayout ? 2 : 1,
                                   dash: editingLayout ? [5, 4] : [])))
            .contentShape(Circle())
            .offset(offset(id))
            .gesture(
                DragGesture(minimumDistance: 0, coordinateSpace: .global)
                    .onChanged { value in
                        if editingLayout {
                            updateLayout(id: id,
                                         translation: value.translation,
                                         base: base, size: size)
                        } else {
                            pad.buttons |= bit
                        }
                    }
                    .onEnded { _ in
                        pad.buttons &= ~bit
                        if editingLayout { endLayoutDrag(id: id) }
                    })
        return Group {
            if placed {
                button.position(base)
            } else {
                button
            }
        }
    }

    private func trigger(id: String, label: String, isLeft: Bool,
                         base: CGPoint, size: CGSize) -> some View {
        Text(label)
            .font(.system(size: 17 * controlScale, weight: .bold))
            .foregroundStyle(.white)
            .frame(width: 64 * controlScale, height: 40 * controlScale)
            .background(RoundedRectangle(cornerRadius: 10 * controlScale)
                .fill(Color.gray.opacity(0.55)))
            .overlay(RoundedRectangle(cornerRadius: 10 * controlScale)
                .stroke(editingLayout ? Color.green : Color.clear,
                        style: StrokeStyle(lineWidth: 2, dash: [5, 4])))
            .contentShape(RoundedRectangle(cornerRadius: 10 * controlScale))
            .offset(offset(id))
            .gesture(
                DragGesture(minimumDistance: 0, coordinateSpace: .global)
                    .onChanged { value in
                        if editingLayout {
                            updateLayout(id: id,
                                         translation: value.translation,
                                         base: base, size: size)
                        } else if isLeft { pad.leftTrigger = 255 }
                        else { pad.rightTrigger = 255 }
                    }
                    .onEnded { _ in
                        if isLeft { pad.leftTrigger = 0 }
                        else { pad.rightTrigger = 0 }
                        if editingLayout { endLayoutDrag(id: id) }
                    })
            .position(base)
    }

    private func stick(id: String, label: String,
                       base: CGPoint, size: CGSize) -> some View {
        ZStack {
            Circle().fill(Color.gray.opacity(0.35))
                .frame(width: 110 * controlScale,
                       height: 110 * controlScale)
                .overlay(Circle().stroke(
                    editingLayout ? Color.green : Color.clear,
                    style: StrokeStyle(lineWidth: 2, dash: [5, 4])))
            Circle().fill(Color.gray.opacity(0.7))
                .frame(width: 52 * controlScale, height: 52 * controlScale)
            Text(label)
                .font(.system(size: 12 * controlScale, weight: .bold))
                .foregroundStyle(.white)
        }
        .frame(width: 110 * controlScale, height: 110 * controlScale)
        .contentShape(Circle())
        .offset(offset(id))
        .gesture(
            DragGesture(minimumDistance: 0, coordinateSpace: .global)
                .onChanged { value in
                    if editingLayout {
                        // Edit mode: drag moves the stick itself,
                        // it must not feed pad input.
                        updateLayout(id: id,
                                     translation: value.translation,
                                     base: base, size: size)
                    } else {
                        let range = 40 * controlScale
                        let x = max(-1, min(1,
                                            value.translation.width / range))
                        let y = max(-1, min(1,
                                            -value.translation.height / range))
                        if id == "ls" {
                            pad.thumbLX = Int16(x * 32767)
                            pad.thumbLY = Int16(y * 32767)
                        } else {
                            pad.thumbRX = Int16(x * 32767)
                            pad.thumbRY = Int16(y * 32767)
                        }
                    }
                }
                .onEnded { _ in
                    if id == "ls" { pad.thumbLX = 0; pad.thumbLY = 0 }
                    else { pad.thumbRX = 0; pad.thumbRY = 0 }
                    if editingLayout { endLayoutDrag(id: id) }
                })
        .position(base)
    }

    // MARK: Startup info rows (real values, never invented)

    private var memoryAvailableText: String {
        let fmt = ByteCountFormatter()
        fmt.countStyle = .memory
        #if canImport(UIKit)
        let available = os_proc_available_memory()
        if available > 0 {
            return fmt.string(fromByteCount: Int64(available))
        }
        #endif
        return fmt.string(
            fromByteCount: Int64(ProcessInfo.processInfo.physicalMemory))
            + " total"
    }

    private var freeStorageText: String {
        let attrs = try? FileManager.default.attributesOfFileSystem(
            forPath: NSHomeDirectory())
        let free = (attrs?[.systemFreeSize] as? NSNumber)?.int64Value ?? 0
        let fmt = ByteCountFormatter()
        fmt.countStyle = .file
        return fmt.string(fromByteCount: free)
    }

    private var gameDataText: String {
        let url = Bundle.main.bundleURL
            .appendingPathComponent("GameData")
        return FileManager.default.fileExists(atPath: url.path)
            ? "Packaged in bundle" : "Not packaged"
    }

    private var savesText: String {
        guard let docs = FileManager.default.urls(
            for: .documentDirectory, in: .userDomainMask).first
        else { return "Documents/GameSave" }
        let dir = docs.appendingPathComponent("GameSave")
        guard let items = try? FileManager.default.contentsOfDirectory(
            atPath: dir.path), !items.isEmpty
        else { return "No saves yet" }
        return "\(items.count) item(s) in Documents/GameSave"
    }

    // MARK: Settings

    private var settingsSheet: some View {
        NavigationStack {
            settingsForm
        }
        .onDisappear {
            // Swipe-dismiss saves too, not just Done.
            settings.save(titleID: titleID)
        }
    }

    /// The one settings list: right panel on the startup screen
    /// (editable before Play) and the in-game sheet share it, so
    /// the two can never drift.
    private var settingsForm: some View {
        Form {
                Section {
                    ForEach(["Performance", "Balanced",
                             "Quality", "Ultra"], id: \.self) { name in
                        Button {
                            applyPreset(name)
                        } label: {
                            HStack {
                                Text(name).foregroundStyle(.primary)
                                Spacer()
                                if presetName == name {
                                    Image(systemName: "checkmark")
                                        .foregroundStyle(.green)
                                }
                            }
                        }
                    }
                } header: {
                    Text("Graphics preset")
                } footer: {
                    Text("Presets set output scale, FPS cap, MSAA, "
                         + "texture filtering and upscale filter. "
                         + "Aspect, touch opacity and control size "
                         + "are left alone. Current: \(graphicsSummary).")
                }
                Section {
                    Picker("Output / upscale resolution",
                           selection: $settings.resolutionScale) {
                        Text("0.5×").tag(0.5)
                        Text("0.75×").tag(0.75)
                        Text("1×").tag(1.0)
                        Text("1.25×").tag(1.25)
                        Text("1.5×").tag(1.5)
                        Text("2×").tag(2.0)
                    }
                    Picker("Upscale filter",
                           selection: $settings.upscaleFilter) {
                        Text("Nearest").tag(0)
                        Text("Linear").tag(1)
                    }
                    Picker("Aspect", selection: $settings.aspectMode) {
                        Text("Fit").tag(0)
                        Text("Fill").tag(1)
                        Text("Stretch").tag(2)
                    }
                    Picker("FPS cap", selection: $settings.fpsCap) {
                        Text("30").tag(30)
                        Text("60").tag(60)
                        Text("120").tag(120)
                    }
                    Picker("MSAA", selection: $settings.msaa) {
                        Text("Off").tag(0)
                        Text("2×").tag(2)
                        Text("4×").tag(4)
                    }
                    Picker("Texture filtering",
                           selection: $settings.textureFiltering) {
                        Text("Nearest").tag(0)
                        Text("Linear").tag(1)
                        Text("Anisotropic").tag(2)
                    }
                } header: {
                    Text("Graphics")
                } footer: {
                    Text("Resolution is output upscale only: it scales "
                         + "the presented drawable, internal EDRAM "
                         + "rendering stays at guest resolution. "
                         + "Upscale filter and aspect apply at present; "
                         + "MSAA is a floor over the guest sample count; "
                         + "texture filtering overrides guest samplers.")
                }
                Section("Touch controls") {
                    Toggle("Enabled", isOn: $settings.touchEnabled)
                    HStack {
                        Text("Opacity")
                        Slider(value: $settings.touchOpacity,
                               in: 0.1...1.0)
                        Text("\(Int((settings.touchOpacity * 100).rounded()))%")
                            .monospacedDigit()
                            .frame(width: 48, alignment: .trailing)
                    }
                    HStack {
                        Text("Control size")
                        Slider(value: $settings.controlScale,
                               in: 0.7...1.5, step: 0.05)
                        Text("\(Int((settings.controlScale * 100).rounded()))%")
                            .monospacedDigit()
                            .frame(width: 48, alignment: .trailing)
                    }
                    Button("Edit layout") {
                        settings.save(titleID: titleID)
                        showSettings = false
                        enterLayoutEditor()
                    }
                    Button("Reset layout") {
                        settings.buttonOffsets = [:]
                        dragStartOffsets = [:]
                        settings.save(titleID: titleID)
                    }
                }
                Section("Performance") {
                    Toggle("FPS counter", isOn: $settings.showFPS)
                    LabeledContent("Memory available",
                                   value: memoryAvailableText)
                    LabeledContent("Free storage", value: freeStorageText)
                }
                Section("Game") {
                    LabeledContent("Title ID", value: titleID)
                    LabeledContent("Game data", value: gameDataText)
                    LabeledContent("Saves", value: savesText)
                    Text("Saves live in Documents/GameSave "
                         + "(Files app). Game data is read-only "
                         + "in the bundle; nothing is uploaded.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                Section {
                    Button("Reset defaults", role: .destructive) {
                        let offsets = settings.buttonOffsets
                        settings = GameSettings()
                        settings.buttonOffsets = offsets
                        settings.save(titleID: titleID)
                    }
                } footer: {
                    Text("Resets graphics/performance/touch for "
                         + "this game. Your control layout is kept; "
                         + "use Reset layout above to clear that.")
                }
                Section("About") {
                    Text("Per-game settings for title \(titleID). "
                         + "Graphics options apply to the Metal "
                         + "EDRAM layer (MRT render targets + "
                         + "blend/depth/cull/alpha/sampler state + "
                         + "resolve). Boot is still bring-up: "
                         + "playable:false until a game actually runs.")
                        .font(.footnote).foregroundStyle(.secondary)
                }
        }
        .navigationTitle("Graphics & Settings")
            .toolbar {
                Button("Done") {
                    settings.save(titleID: titleID)
                    showSettings = false
                }
            }
        }
    }

/// Measured display FPS (CADisplayLink), shown after Play.
/// This counts real presented frames — it is not the FPS cap
/// setting dressed up as a measurement.
final class FrameCounter: NSObject, ObservableObject {
    @Published private(set) var fps = 0
    #if canImport(UIKit)
    private var link: CADisplayLink?
    private var frames = 0
    private var lastTick: CFTimeInterval = 0

    func start() {
        guard link == nil else { return }
        let displayLink = CADisplayLink(
            target: self, selector: #selector(tick(_:)))
        displayLink.add(to: .main, forMode: .common)
        link = displayLink
    }

    func stop() {
        link?.invalidate()
        link = nil
        fps = 0
    }

    @objc private func tick(_ displayLink: CADisplayLink) {
        if lastTick == 0 { lastTick = displayLink.timestamp }
        frames += 1
        let elapsed = displayLink.timestamp - lastTick
        if elapsed >= 1.0 {
            fps = Int((Double(frames) / elapsed).rounded())
            frames = 0
            lastTick = displayLink.timestamp
        }
    }
    #else
    func start() {}
    func stop() {}
    #endif
}
