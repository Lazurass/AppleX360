import Foundation
import GameController

/// Physical controller support (MFi / Xbox / PlayStation pads via
/// GameController). Polls the first extended gamepad into PadState;
/// touch overlay merges on top in the view.
enum ControllerInput {
    static func poll() -> PadState {
        var state = PadState()
        guard let pad = GCController.controllers()
            .first(where: { $0.extendedGamepad != nil })?
            .extendedGamepad else { return state }
        func set(_ pressed: Bool, _ bit: UInt16) {
            if pressed { state.buttons |= bit }
        }
        set(pad.buttonA.isPressed, PadState.a)
        set(pad.buttonB.isPressed, PadState.b)
        set(pad.buttonX.isPressed, PadState.x)
        set(pad.buttonY.isPressed, PadState.y)
        set(pad.leftShoulder.isPressed, PadState.leftShoulder)
        set(pad.rightShoulder.isPressed, PadState.rightShoulder)
        set(pad.dpad.up.isPressed, PadState.dpadUp)
        set(pad.dpad.down.isPressed, PadState.dpadDown)
        set(pad.dpad.left.isPressed, PadState.dpadLeft)
        set(pad.dpad.right.isPressed, PadState.dpadRight)
        set(pad.buttonMenu.isPressed, PadState.start)
        set(pad.buttonOptions?.isPressed ?? false, PadState.back)
        set(pad.leftThumbstickButton?.isPressed ?? false, PadState.leftThumb)
        set(pad.rightThumbstickButton?.isPressed ?? false, PadState.rightThumb)
        state.leftTrigger = UInt8(pad.leftTrigger.value * 255)
        state.rightTrigger = UInt8(pad.rightTrigger.value * 255)
        state.thumbLX = Int16(pad.leftThumbstick.xAxis.value * 32767)
        state.thumbLY = Int16(pad.leftThumbstick.yAxis.value * 32767)
        state.thumbRX = Int16(pad.rightThumbstick.xAxis.value * 32767)
        state.thumbRY = Int16(pad.rightThumbstick.yAxis.value * 32767)
        return state
    }

    static var connectedName: String? {
        GCController.controllers().first?.vendorName
    }
}
