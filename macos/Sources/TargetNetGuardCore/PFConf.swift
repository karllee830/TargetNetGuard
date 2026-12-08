import Foundation

/// Edits a PF root ruleset (either `/etc/pf.conf` or the live `pfctl -sr`
/// output) so that this tool's anchor is the first filter rule.
public struct PFConf {
    public static let beginMarker = "# BEGIN TargetNetGuard"
    public static let endMarker = "# END TargetNetGuard"
    static let filterPrefixes = ["anchor ", "pass ", "block ", "match ", "antispoof "]

    public let anchor: String
    public let blockedPath: String

    public init(anchor: String, blockedPath: String) {
        self.anchor = anchor
        self.blockedPath = blockedPath
    }

    /// Returns `text` with exactly one entry for the anchor before the first
    /// filter rule. With `disk`, everything between the markers is replaced
    /// and a `load anchor` line is appended so the fallback rules load at boot.
    public func addEntry(_ text: String, disk: Bool) throws -> String {
        var lines: [String] = [], inside = false
        for line in text.components(separatedBy: "\n") {
            if disk && line == Self.beginMarker {
                guard !inside else { throw GuardError("Nested PF markers") }
                inside = true; continue
            }
            if disk && line == Self.endMarker {
                guard inside else { throw GuardError("Unmatched PF marker") }
                inside = false; continue
            }
            if inside { continue }
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("anchor \"\(anchor)\"") || t.hasPrefix("load anchor \"\(anchor)\"") { continue }
            lines.append(line)
        }
        guard !inside else { throw GuardError("Unclosed PF marker") }
        let index = lines.firstIndex { line in
            let t = line.trimmingCharacters(in: .whitespaces)
            return Self.filterPrefixes.contains { t.hasPrefix($0) }
        } ?? lines.count
        let entry = "anchor \"\(anchor)\" quick"
        lines.insert(contentsOf: disk ? [Self.beginMarker, entry, Self.endMarker] : [entry], at: index)
        while lines.last == "" { lines.removeLast() }
        if disk {
            lines += [Self.beginMarker, "load anchor \"\(anchor)\" from \"\(blockedPath)\"", Self.endMarker]
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// True when the first filter rule of `root` is this anchor.
    public func hasFirstEntry(_ root: String) -> Bool {
        let filters = root.split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { line in Self.filterPrefixes.contains(where: line.hasPrefix) }
        return filters.first?.hasPrefix("anchor \"\(anchor)\" quick") == true
    }
}

public struct GuardError: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}
