import Foundation

/// What the system reports about one physical interface's default route.
public struct PathObservation: Equatable {
    public var interface = ""
    public var linkActive = false
    public var gateway4 = ""
    public var gateway6 = ""
    public var mac4 = ""
    public var mac6 = ""

    public init() {}

    /// The configured router this path leads to, if both its address and its
    /// ARP-resolved MAC match.
    public func trustedRouter(in config: Config) -> TrustedRouter? {
        guard linkActive, config.interfaces.contains(interface) else { return nil }
        return config.trustedRouters.first { $0.ipv4 == gateway4 && $0.mac == mac4 }
    }

    public func trusted4(in config: Config) -> Bool { trustedRouter(in: config) != nil }

    /// IPv6 additionally needs the router's link-local address and NDP MAC.
    public func trusted6(in config: Config) -> Bool {
        guard let router = trustedRouter(in: config), let ipv6 = router.ipv6 else { return false }
        return gateway6 == ipv6 && mac6 == router.mac
    }
}

public struct Observation: Equatable {
    public var paths: [PathObservation] = []
    /// A VPN service with the configured Surge provider is installed.
    public var surgeIdentity = false
    public var surgeConnected = false
    public var surgeInterface = ""

    public init() {}

    public func permittedSurgeInterface(in config: Config) -> String? {
        guard config.surge.enabled, surgeIdentity, surgeConnected,
              surgeInterface.range(of: "^utun[0-9]+$", options: .regularExpression) != nil else { return nil }
        return surgeInterface
    }
}

func pfList(_ networks: [String]) -> String { "{ " + networks.joined(separator: ", ") + " }" }

/// The anchor ruleset for an observation. Passes come first; everything else
/// headed for a protected network is refused. Rules keep no state so that
/// every packet is re-evaluated after a network change.
public func rules(for observation: Observation, config: Config) -> String {
    let v4 = config.ipv4Networks, v6 = config.ipv6Networks
    var lines = ["# Managed by TargetNetGuard. Do not edit; regenerated from config.json."]
    for path in observation.paths.sorted(by: { $0.interface < $1.interface }) {
        let iface = path.interface
        if !v4.isEmpty && path.trusted4(in: config) {
            lines.append("pass out quick on \(iface) route-to (\(iface) \(path.gateway4)) inet to \(pfList(v4)) flags any no state label \"tng-router-\(iface)-v4\"")
        }
        if !v6.isEmpty && path.trusted6(in: config) {
            lines.append("pass out quick on \(iface) route-to (\(iface) \(path.gateway6)%\(iface)) inet6 to \(pfList(v6)) flags any no state label \"tng-router-\(iface)-v6\"")
        }
    }
    if let tunnel = observation.permittedSurgeInterface(in: config) {
        if !v4.isEmpty {
            lines.append("pass out quick on \(tunnel) inet to \(pfList(v4)) flags any no state label \"tng-surge-v4\"")
        }
        if !v6.isEmpty {
            lines.append("pass out quick on \(tunnel) inet6 to \(pfList(v6)) flags any no state label \"tng-surge-v6\"")
        }
    }
    if !v4.isEmpty { lines.append("block return out quick inet to \(pfList(v4)) label \"tng-block-v4\"") }
    if !v6.isEmpty { lines.append("block return out quick inet6 to \(pfList(v6)) label \"tng-block-v6\"") }
    return lines.joined(separator: "\n") + "\n"
}

/// The fail-closed ruleset: no exceptions at all.
public func blockedRules(config: Config) -> String { rules(for: Observation(), config: config) }

/// MAC from `arp -n -i <iface> <gateway>` output, or "".
public func parseARP(_ text: String, gateway: String, interface: String) -> String {
    for line in text.split(separator: "\n") {
        let f = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        if f.count >= 6 && f[1] == "(\(gateway))" && f[2] == "at" && f[4] == "on" && f[5] == interface {
            return normalizeMAC(f[3])
        }
    }
    return ""
}

/// MAC from `ndp -n <gateway>%<iface>` output, or "".
public func parseNDP(_ text: String, gateway: String, interface: String) -> String {
    for line in text.split(separator: "\n") {
        let f = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        if f.count >= 3 && f[0] == "\(gateway)%\(interface)" && f[2] == interface {
            return normalizeMAC(f[1])
        }
    }
    return ""
}

/// Fields of each dynamic-store entry that bear on the exceptions. IPv6
/// addresses are left out because temporary addresses rotate on their own.
let fingerprintFields: [(suffix: String, fields: [String])] = [
    ("/IPv4", ["InterfaceName", "Router", "Addresses", "ARPResolvedHardwareAddress", "NetworkSignature"]),
    ("/IPv6", ["InterfaceName", "Router"]),
    ("/Link", ["Active"]),
    ("", ["Status"]),
]

/// A stable text form of the relevant parts of `snapshot`, keyed by store key.
public func networkFingerprint(_ snapshot: [String: [String: Any]]) -> String {
    var lines: [String] = []
    for key in snapshot.keys.sorted() {
        let entry = snapshot[key] ?? [:]
        let fields = fingerprintFields.first { key.hasSuffix($0.suffix) }?.fields ?? []
        let values = fields.map { "\($0)=\(entry[$0].map { String(describing: $0) } ?? "-")" }
        lines.append(key + " " + values.joined(separator: " "))
    }
    return lines.joined(separator: "\n")
}
