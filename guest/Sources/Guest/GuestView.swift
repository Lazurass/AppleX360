import SwiftUI

/// Guest shell: Metal EDRAM view (cached color+depth target,
/// blend/depth state, ordered draws/resolves, frontbuffer) +
/// Xbox 360 touch overlay + graphics settings sheet. Never
/// pretends a game is running.
struct GuestView: View {
    let titleID: String
    let gameTitle: String
    @State private var settings: GameSettings
    @State private var pad = PadState()
    @State private var showSettings = false
    @State private var bootStatus = GuestBoot.status
    @State private var editingLayout = false

    init(titleID: String, gameTitle: String) {
        self.titleID = titleID
        self.gameTitle = gameTitle
        _settings = State(initialValue: GameSettings.load(titleID: titleID))
    }

    var body: some View {
        GeometryReader { geo in
            ZStack {
                MetalGuestView(settings: settings)
                    .ignoresSafeArea()
                VStack(spacing: 8) {
                    Text(gameTitle).font(.title2.bold()).foregroundStyle(.white)
                    Text(bootStatus)
                        .font(.footnote).foregroundStyle(.gray)
                        .multilineTextAlignment(.center)
                    Button("Boot guest") { bootStatus = GuestBoot.start() }
                        .font(.footnote.bold())
                        .padding(.horizontal, 14).padding(.vertical, 7)
                        .background(Color.green.opacity(0.35), in: Capsule())
                        .foregroundStyle(.white)
                    if let name = ControllerInput.connectedName {
                        Text("Controller: \(name)")
                            .font(.footnote).foregroundStyle(.green)
                    }
                }
                if settings.touchEnabled {
                    touchOverlay(size: geo.size)
                        .opacity(settings.touchOpacity)
                }
                VStack {
                    HStack {
                        Spacer()
                        Button(editingLayout ? "Done" : "Layout") {
                            editingLayout.toggle()
                            if !editingLayout { settings.save(titleID: titleID) }
                        }
                        Button("Settings") { showSettings = true }
                    }
                    .font(.footnote.bold())
                    .padding(12)
                    Spacer()
                }
            }
        }
        .sheet(isPresented: $showSettings) {
            settingsSheet
        }
    }

    // MARK: Touch overlay (Xbox 360 layout)

    private func touchOverlay(size: CGSize) -> some View {
        ZStack {
            // Left stick + D-pad
            stick(id: "ls", label: "LS")
                .position(x: size.width * 0.12, y: size.height * 0.72)
            dpad.position(x: size.width * 0.24, y: size.height * 0.84)
            // Right stick + ABXY
            stick(id: "rs", label: "RS")
                .position(x: size.width * 0.76, y: size.height * 0.84)
            padButton(id: "y", label: "Y", bit: PadState.y, color: .yellow)
                .position(x: size.width * 0.90, y: size.height * 0.52)
            padButton(id: "x", label: "X", bit: PadState.x, color: .blue)
                .position(x: size.width * 0.845, y: size.height * 0.64)
            padButton(id: "b", label: "B", bit: PadState.b, color: .red)
                .position(x: size.width * 0.955, y: size.height * 0.64)
            padButton(id: "a", label: "A", bit: PadState.a, color: .green)
                .position(x: size.width * 0.90, y: size.height * 0.76)
            // Shoulders / triggers
            padButton(id: "lb", label: "LB", bit: PadState.leftShoulder,
                      color: .gray)
                .position(x: size.width * 0.10, y: size.height * 0.14)
            padButton(id: "rb", label: "RB", bit: PadState.rightShoulder,
                      color: .gray)
                .position(x: size.width * 0.90, y: size.height * 0.14)
            trigger(id: "lt", label: "LT", isLeft: true)
                .position(x: size.width * 0.22, y: size.height * 0.14)
            trigger(id: "rt", label: "RT", isLeft: false)
                .position(x: size.width * 0.78, y: size.height * 0.14)
            // Back / Guide / Start
            padButton(id: "back", label: "◀", bit: PadState.back, color: .gray)
                .position(x: size.width * 0.42, y: size.height * 0.14)
            padButton(id: "guide", label: "◎", bit: PadState.guide,
                      color: .green)
                .position(x: size.width * 0.50, y: size.height * 0.14)
            padButton(id: "start", label: "▶", bit: PadState.start,
                      color: .gray)
                .position(x: size.width * 0.58, y: size.height * 0.14)
        }
    }

    private var dpad: some View {
        VStack(spacing: 2) {
            padButton(id: "du", label: "▲", bit: PadState.dpadUp, color: .gray)
            HStack(spacing: 2) {
                padButton(id: "dl", label: "◀", bit: PadState.dpadLeft,
                          color: .gray)
                Color.clear.frame(width: 44, height: 44)
                padButton(id: "dr", label: "▶", bit: PadState.dpadRight,
                          color: .gray)
            }
            padButton(id: "dd", label: "▼", bit: PadState.dpadDown,
                      color: .gray)
        }
    }

    private func offset(_ id: String) -> CGSize {
        guard let value = settings.buttonOffsets[id], value.count == 2 else {
            return .zero
        }
        return CGSize(width: value[0], height: value[1])
    }

    private func padButton(id: String, label: String, bit: UInt16,
                           color: Color) -> some View {
        Text(label)
            .font(.headline.bold())
            .foregroundStyle(.white)
            .frame(width: 52, height: 52)
            .background(Circle().fill(color.opacity(0.55)))
            .overlay(Circle().stroke(.white.opacity(0.5)))
            .offset(offset(id))
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { value in
                        if editingLayout {
                            settings.buttonOffsets[id] = [
                                Double(value.translation.width),
                                Double(value.translation.height),
                            ]
                        } else {
                            pad.buttons |= bit
                        }
                    }
                    .onEnded { _ in
                        if !editingLayout { pad.buttons &= ~bit }
                    })
    }

    private func trigger(id: String, label: String, isLeft: Bool) -> some View {
        Text(label)
            .font(.headline.bold())
            .foregroundStyle(.white)
            .frame(width: 64, height: 40)
            .background(RoundedRectangle(cornerRadius: 10)
                .fill(Color.gray.opacity(0.55)))
            .offset(offset(id))
            .gesture(
                DragGesture(minimumDistance: 0)
                    .onChanged { _ in
                        if isLeft { pad.leftTrigger = 255 }
                        else { pad.rightTrigger = 255 }
                    }
                    .onEnded { _ in
                        if isLeft { pad.leftTrigger = 0 }
                        else { pad.rightTrigger = 0 }
                    })
    }

    private func stick(id: String, label: String) -> some View {
        ZStack {
            Circle().fill(Color.gray.opacity(0.35))
                .frame(width: 110, height: 110)
            Circle().fill(Color.gray.opacity(0.7))
                .frame(width: 52, height: 52)
            Text(label).font(.caption.bold()).foregroundStyle(.white)
        }
        .offset(offset(id))
        .gesture(
            DragGesture(minimumDistance: 0)
                .onChanged { value in
                    let x = max(-1, min(1, value.translation.width / 40))
                    let y = max(-1, min(1, -value.translation.height / 40))
                    if id == "ls" {
                        pad.thumbLX = Int16(x * 32767)
                        pad.thumbLY = Int16(y * 32767)
                    } else {
                        pad.thumbRX = Int16(x * 32767)
                        pad.thumbRY = Int16(y * 32767)
                    }
                }
                .onEnded { _ in
                    if id == "ls" { pad.thumbLX = 0; pad.thumbLY = 0 }
                    else { pad.thumbRX = 0; pad.thumbRY = 0 }
                })
    }

    // MARK: Settings

    private var settingsSheet: some View {
        NavigationStack {
            Form {
                Section("Graphics") {
                    Picker("Resolution scale", selection: $settings.resolutionScale) {
                        Text("0.5×").tag(0.5)
                        Text("0.75×").tag(0.75)
                        Text("1×").tag(1.0)
                        Text("1.5×").tag(1.5)
                        Text("2×").tag(2.0)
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
                    Picker("Texture filtering", selection: $settings.textureFiltering) {
                        Text("Nearest").tag(0)
                        Text("Linear").tag(1)
                        Text("Anisotropic").tag(2)
                    }
                }
                Section("Touch controls") {
                    Toggle("Enabled", isOn: $settings.touchEnabled)
                    HStack {
                        Text("Opacity")
                        Slider(value: $settings.touchOpacity, in: 0.1...1.0)
                    }
                    Button("Reset layout") { settings.buttonOffsets = [:] }
                }
                Section("About") {
                    Text("Per-game settings for title \(titleID). "
                         + "Graphics options apply to the Metal "
                         + "EDRAM layer (MRT render targets + blend/depth/cull/alpha/sampler state + resolve).")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Guest Settings")
            .toolbar {
                Button("Done") {
                    settings.save(titleID: titleID)
                    showSettings = false
                }
            }
        }
    }
}
