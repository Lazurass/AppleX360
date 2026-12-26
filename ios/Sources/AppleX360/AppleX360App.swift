import SwiftUI

@main
struct AppleX360App: App {
    init() { CrashLog.install() }
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}
