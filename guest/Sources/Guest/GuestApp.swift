import SwiftUI

/// AppleX360 guest shell template. Package stage stamps the real
/// title ID/name in; until compiled lifted code + HLE + GPU are
/// linked, the shell says so instead of faking a game.
@main
struct GuestApp: App {
    // Stamped per game by the package stage.
    static let titleID = "00000000"
    static let gameTitle = "Guest"

    var body: some Scene {
        WindowGroup {
            GuestView(titleID: Self.titleID, gameTitle: Self.gameTitle)
        }
    }
}
