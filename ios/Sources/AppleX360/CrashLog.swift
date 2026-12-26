import Foundation

/// Crash logging: uncaught exceptions + fatal signals append a line to
/// the persistent log file before the process dies, so Settings → Logs
/// shows what killed it last session.
enum CrashLog {
    static func install() {
        NSSetUncaughtExceptionHandler { exception in
            LogStore.append("[crash] exception \(exception.name.rawValue): \(exception.reason ?? "?")")
            LogStore.append("[crash] stack: \(exception.callStackSymbols.prefix(12).joined(separator: " | "))")
        }
        for signalCode in [SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP] {
            signal(signalCode) { code in
                // Async-signal context: minimal work, then re-raise.
                let message = "[crash] signal \(code)\n"
                let path = LogStore.fileURL.path
                let fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0o644)
                if fd >= 0 {
                    _ = message.withCString { write(fd, $0, strlen($0)) }
                    close(fd)
                }
                signal(code, SIG_DFL)
                raise(code)
            }
        }
        LogStore.append("[app] crash logging installed")
    }
}
