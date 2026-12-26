import Foundation

/// Exact profiles: one profile matches one verified executable hash.
/// Unknown builds stop — never guessed.
enum Profiles {
    struct Profile {
        let title: String
        let region: String
        let xexSHA256: String
    }

    static let all: [Profile] = [
        Profile(
            title: "Deadpool",
            region: "USA",
            xexSHA256: "5a78a5f5319d79a2d64eebff5be10aed83b06263c1ad69a39d077fd6da82c002"
        )
    ]

    static func match(sha256: String) -> Profile? {
        all.first { $0.xexSHA256 == sha256.lowercased() }
    }
}
