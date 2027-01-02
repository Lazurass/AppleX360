import Foundation

/// Per-game guest settings, persisted in the guest app keyed by
/// title ID. `resolutionScale` is an OUTPUT upscale: it scales
/// the presented drawable (see MetalGuestView), while internal
/// EDRAM rendering stays at guest resolution — it does not
/// re-render the game at a higher internal resolution, and
/// nothing here makes a game playable (playable:false).
struct GameSettings: Codable, Equatable {
    var resolutionScale: Double = 1.0   // output upscale 0.5 ... 2.0
    var fpsCap: Int = 60                // 30 / 60 / 120
    var msaa: Int = 0                   // 0 / 2 / 4
    var textureFiltering: Int = 1       // 0 nearest, 1 linear, 2 aniso
    var upscaleFilter: Int = 1          // 0 nearest, 1 linear
    var aspectMode: Int = 0             // 0 fit, 1 fill, 2 stretch
    var touchOpacity: Double = 0.55
    var touchEnabled: Bool = true
    var controlScale: Double = 1.0      // touch control size 0.7 ... 1.5
    var showFPS: Bool = true            // measured FPS counter overlay
    /// Button centre offsets (points) from default layout, by button id.
    var buttonOffsets: [String: [Double]] = [:]

    init() {}

    private enum CodingKeys: String, CodingKey {
        case resolutionScale, fpsCap, msaa, textureFiltering
        case upscaleFilter, aspectMode
        case touchOpacity, touchEnabled, controlScale, buttonOffsets, showFPS
    }

    /// Backward-compatible decode: every field is optional in the
    /// stored JSON, so settings saved by older builds (which lack
    /// upscaleFilter / aspectMode / controlScale) still load with
    /// the defaults above instead of resetting the whole record.
    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        resolutionScale = try container.decodeIfPresent(
            Double.self, forKey: .resolutionScale) ?? 1.0
        fpsCap = try container.decodeIfPresent(
            Int.self, forKey: .fpsCap) ?? 60
        msaa = try container.decodeIfPresent(
            Int.self, forKey: .msaa) ?? 0
        textureFiltering = try container.decodeIfPresent(
            Int.self, forKey: .textureFiltering) ?? 1
        upscaleFilter = try container.decodeIfPresent(
            Int.self, forKey: .upscaleFilter) ?? 1
        aspectMode = try container.decodeIfPresent(
            Int.self, forKey: .aspectMode) ?? 0
        touchOpacity = try container.decodeIfPresent(
            Double.self, forKey: .touchOpacity) ?? 0.55
        touchEnabled = try container.decodeIfPresent(
            Bool.self, forKey: .touchEnabled) ?? true
        controlScale = try container.decodeIfPresent(
            Double.self, forKey: .controlScale) ?? 1.0
        buttonOffsets = try container.decodeIfPresent(
            [String: [Double]].self, forKey: .buttonOffsets) ?? [:]
        showFPS = try container.decodeIfPresent(
            Bool.self, forKey: .showFPS) ?? true
    }

    static func load(titleID: String) -> GameSettings {
        let key = "guestSettings.\(titleID)"
        guard let data = UserDefaults.standard.data(forKey: key),
              let decoded = try? JSONDecoder().decode(GameSettings.self,
                                                      from: data) else {
            return GameSettings()
        }
        return decoded
    }

    func save(titleID: String) {
        let key = "guestSettings.\(titleID)"
        if let data = try? JSONEncoder().encode(self) {
            UserDefaults.standard.set(data, forKey: key)
        }
    }
}

/// One frame of Xbox 360 pad input, fed by touch overlay and/or a
/// physical controller. HLE input (XInput) will read this.
struct PadState: Equatable {
    var buttons: UInt16 = 0  // XINPUT_GAMEPAD_* bitmask
    var leftTrigger: UInt8 = 0
    var rightTrigger: UInt8 = 0
    var thumbLX: Int16 = 0
    var thumbLY: Int16 = 0
    var thumbRX: Int16 = 0
    var thumbRY: Int16 = 0

    static let dpadUp: UInt16 = 0x0001
    static let dpadDown: UInt16 = 0x0002
    static let dpadLeft: UInt16 = 0x0004
    static let dpadRight: UInt16 = 0x0008
    static let start: UInt16 = 0x0010
    static let back: UInt16 = 0x0020
    static let leftThumb: UInt16 = 0x0040
    static let rightThumb: UInt16 = 0x0080
    static let leftShoulder: UInt16 = 0x0100
    static let rightShoulder: UInt16 = 0x0200
    static let guide: UInt16 = 0x0400
    static let a: UInt16 = 0x1000
    static let b: UInt16 = 0x2000
    static let x: UInt16 = 0x4000
    static let y: UInt16 = 0x8000
}
