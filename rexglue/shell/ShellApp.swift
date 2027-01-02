import SwiftUI

// AppleX360 generic guest shell (M0 toolchain proof).
// Game-agnostic: no game code, no title hardcode. M1+ links the pinned
// ReXGlue runtime + XeniOS Metal driver and imports the user's dump at
// runtime, hash-checked before Play. playable:false until device evidence.
@main
struct AppleX360ShellApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

struct ContentView: View {
    var body: some View {
        VStack(spacing: 12) {
            Text("AppleX360").font(.largeTitle).bold()
            Text("ReXGlue graft M0 shell").foregroundStyle(.secondary)
            Text("No game loaded. Import a dump in the builder to build a guest.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
        }
        .padding()
    }
}
