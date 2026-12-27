import Foundation

/// Per-game guest settings, persisted in the guest app keyed by
/// title ID. Graphics options are stored now and applied by the
/// Xenos→Metal layer when it lands — nothing here fakes rendering.
struct GameSettings: Codable {
    var resolutionScale: Double = 1.0   // 0.5 ... 2.0
    var fpsCap: Int = 60                // 30 / 60 / 120
    var msaa: Int = 0                   // 0 / 2 / 4
    var textureFiltering: Int = 1       // 0 nearest, 1 linear, 2 aniso
    var touchOpacity: Double = 0.55
    var touchEnabled: Bool = true
    /// Button centre offsets (points) from default layout, by button id.
    var buttonOffsets: [String: [Double]] = [:]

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
struct PadState {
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
