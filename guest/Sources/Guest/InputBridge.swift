import Foundation

/// Shared input bridge (GPT audit 2027-01-02: GuestView pad was a
/// dead end, never passed to MetalGuestView/HLE). Touch overlay and
/// physical controller merge here; XInput HLE reads `current()`.
/// SDL/ReXGlue guest: feed via SDL virtual gamepad once TitleApp
/// boots on device — not claimed working until device test.
enum InputBridge {
    private static let lock = NSLock()
    private static var touch = PadState()
    static func publishTouch(_ state: PadState) {
        lock.lock(); touch = state; lock.unlock()
    }
    static func releaseAll() { publishTouch(PadState()) }
    static func current() -> PadState {
        lock.lock(); let t = touch; lock.unlock()
        let c = ControllerInput.poll()
        var m = PadState()
        m.buttons = t.buttons | c.buttons
        m.leftTrigger = max(t.leftTrigger, c.leftTrigger)
        m.rightTrigger = max(t.rightTrigger, c.rightTrigger)
        m.thumbLX = c.thumbLX != 0 ? c.thumbLX : t.thumbLX
        m.thumbLY = c.thumbLY != 0 ? c.thumbLY : t.thumbLY
        m.thumbRX = c.thumbRX != 0 ? c.thumbRX : t.thumbRX
        m.thumbRY = c.thumbRY != 0 ? c.thumbRY : t.thumbRY
        return m
    }
}
