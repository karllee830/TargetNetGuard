import Foundation

public enum Layout {
    public static let label = "local.target-net-guard"
    public static let anchor = label
    public static let base = "/Library/Application Support/TargetNetGuard"
    public static let configPath = base + "/config.json"
    public static let blockedPath = base + "/blocked.pf"
    public static let statusPath = base + "/status.json"
    public static let incidentsPath = base + "/incidents.json"
    public static let tokenPath = base + "/pf-token"
    public static let ruleDiffPath = base + "/last-rule-diff.json"
    public static let logNames = ["service.log", "service-error.log"]
}

public let version = "1.0.0"

/// Runs a program and returns its exit status with stdout (and stderr,
/// unless `stdoutOnly` and the program succeeded).
///
/// `Process.waitUntilExit` spins the current run loop, so callers on the main
/// run loop must tolerate re-entrant callbacks.
public func run(_ executable: String, _ arguments: [String], input: String? = nil,
                stdoutOnly: Bool = false) -> (status: Int32, output: String) {
    let p = Process(), output = Pipe(), errors = Pipe()
    p.executableURL = URL(fileURLWithPath: executable)
    p.arguments = arguments
    p.standardOutput = output
    p.standardError = errors
    let stdinPipe = input.map { _ in Pipe() }
    p.standardInput = stdinPipe ?? FileHandle.nullDevice
    do { try p.run() } catch { return (127, error.localizedDescription) }

    // Drain stderr concurrently so a chatty program cannot block on a full pipe.
    var errorData = Data()
    let drained = DispatchSemaphore(value: 0)
    DispatchQueue.global().async {
        errorData = errors.fileHandleForReading.readDataToEndOfFile()
        drained.signal()
    }
    if let stdinPipe, let input {
        stdinPipe.fileHandleForWriting.write(Data(input.utf8))
        try? stdinPipe.fileHandleForWriting.close()
    }
    let data = output.fileHandleForReading.readDataToEndOfFile()
    drained.wait()
    p.waitUntilExit()
    let err = (stdoutOnly && p.terminationStatus == 0) ? "" : String(decoding: errorData, as: UTF8.self)
    return (p.terminationStatus, String(decoding: data, as: UTF8.self) + err)
}
