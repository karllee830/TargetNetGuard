import Darwin
import Foundation
import SystemConfiguration

/// The daemon: keeps the anchor loaded, attached first in the live root
/// ruleset and in /etc/pf.conf, PF enabled, and the anchor's exceptions in
/// line with the current network state.
public final class Guard {
    /// Seconds between reconciliation passes. PF changes raise no
    /// notification, so this bounds how long tampering goes unrepaired.
    public static let watchdogInterval: TimeInterval = 2

    public let config: Config
    public var store: SCDynamicStore?
    let pfConf = PFConf(anchor: Layout.anchor, blockedPath: Layout.blockedPath)

    var lastRules = "", liveSnapshot = "", lastError = ""
    var lastStatus = Data()
    var tick = 0, recoveryCount = 0
    var referenceChecked = false
    var cycleBusy = false, pendingRevoke = false
    var lastFingerprint: String?
    var incidents: [[String: Any]]

    public init(config: Config) {
        self.config = config
        let data = try? Data(contentsOf: URL(fileURLWithPath: Layout.incidentsPath))
        incidents = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [[String: Any]] } ?? []
    }

    // MARK: PF helpers

    func pfctl(_ args: [String], input: String? = nil) throws -> String {
        let result = run("/sbin/pfctl", args, input: input, stdoutOnly: args.contains("-sr") || args.contains("-sn"))
        guard result.status == 0 else { throw GuardError("pfctl \(args): \(result.output)") }
        return result.output
    }

    public func load(_ text: String) throws {
        _ = try pfctl(["-a", Layout.anchor, "-f", "-"], input: text)
        lastRules = text
        liveSnapshot = try pfctl(["-a", Layout.anchor, "-sr"])
    }

    public func loadBlocked() throws { try load(blockedRules(config: config)) }

    /// Holds a PF enable reference of our own so PF stays on while other
    /// components release theirs.
    func enable() throws {
        let info = try pfctl(["-s", "info"])
        let wasDisabled = !info.contains("Status: Enabled")
        if referenceChecked && !wasDisabled && tick % 30 != 0 { return }
        let old = (try? String(contentsOfFile: Layout.tokenPath, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)) ?? ""
        let references = try pfctl(["-s", "References"])
        if !old.isEmpty && references.components(separatedBy: .whitespacesAndNewlines).contains(old) {
            if wasDisabled { _ = try pfctl(["-e"]) }
        } else {
            let result = try pfctl(["-E"])
            guard let range = result.range(of: "Token : "),
                  let token = result[range.upperBound...].split(whereSeparator: { $0.isWhitespace }).first,
                  token.allSatisfy({ $0.isNumber }) else { throw GuardError("Missing PF reference token") }
            try String(token).write(toFile: Layout.tokenPath, atomically: true, encoding: .utf8)
            chmod(Layout.tokenPath, 0o600)
        }
        referenceChecked = true
        guard try pfctl(["-s", "info"]).contains("Status: Enabled") else { throw GuardError("PF is still disabled") }
        if wasDisabled { incident("repaired", "PF was disabled; re-enabled.") }
    }

    /// Re-attaches the anchor to the live root ruleset if something reloaded it.
    func repairLive() throws {
        let old = try pfctl(["-sr"])
        if pfConf.hasFirstEntry(old) { return }
        // Make sure the child blocks before it is reconnected.
        try loadBlocked()
        let candidate = try pfConf.addEntry(old, disk: false)
        _ = try pfctl(["-n", "-R", "-f", "-"], input: candidate)
        // -R replaces root filter rules only: NAT, states and child anchors stay.
        _ = try pfctl(["-R", "-f", "-"], input: candidate)
        guard pfConf.hasFirstEntry(try pfctl(["-sr"])) else { throw GuardError("Main entry recovery failed") }
        recoveryCount += 1
        incident("repaired", "PF root entry was missing; restored.")
        log("Recovered main PF filter entry; retained other root rules and child anchors")
    }

    /// Restores the boot-time entry in /etc/pf.conf (macOS updates reset it)
    /// and keeps the fallback file in line with the config.
    func repairDisk() throws -> Bool {
        let fallback = blockedRules(config: config)
        if (try? String(contentsOfFile: Layout.blockedPath, encoding: .utf8)) != fallback {
            try fallback.write(toFile: Layout.blockedPath, atomically: true, encoding: .utf8)
            chmod(Layout.blockedPath, 0o644)
            log("Rewrote fallback rules")
        }

        let path = "/etc/pf.conf"
        let old = try String(contentsOfFile: path, encoding: .utf8)
        let new = try pfConf.addEntry(old, disk: true)
        if old == new { return false }
        let temporary = "/etc/.pf.conf.target-net-guard-" + UUID().uuidString
        defer { try? FileManager.default.removeItem(atPath: temporary) }
        try new.write(toFile: temporary, atomically: false, encoding: .utf8)
        chmod(temporary, 0o600)
        _ = try pfctl(["-n", "-f", temporary])
        let backup = Layout.base + "/pf.conf.recovery-" + String(Int(Date().timeIntervalSince1970))
        try old.write(toFile: backup, atomically: true, encoding: .utf8)
        chmod(backup, 0o600)
        // Only replace the version inspected; retry next cycle if another writer raced us.
        guard try String(contentsOfFile: path, encoding: .utf8) == old else {
            throw GuardError("PF config changed concurrently")
        }
        chmod(temporary, 0o644)
        guard rename(temporary, path) == 0 else { throw GuardError("Cannot replace PF config") }
        return true
    }

    // MARK: Network state

    func dictionary(_ key: String) -> [String: Any] {
        guard let store else { return [:] }
        return SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any] ?? [:]
    }

    func keys(_ pattern: String) -> [String] {
        guard let store else { return [] }
        return (SCDynamicStoreCopyKeyList(store, pattern as CFString) as? [String] ?? []).sorted()
    }

    /// MAC of `gateway` on `iface`. An expired ARP entry would make a trusted
    /// router look untrusted, so an empty lookup is retried after one ping.
    func gatewayMAC(_ gateway: String, on iface: String) -> String {
        let lookup = { parseARP(run("/usr/sbin/arp", ["-n", "-i", iface, gateway]).output, gateway: gateway, interface: iface) }
        let mac = lookup()
        if !mac.isEmpty { return mac }
        // -t caps the wait at one second when the gateway does not answer.
        _ = run("/sbin/ping", ["-c", "1", "-W", "300", "-t", "1", "-q", "-b", iface, gateway])
        return lookup()
    }

    public func observe() -> Observation {
        var observation = Observation()
        var byInterface: [String: PathObservation] = [:]
        for key in keys("State:/Network/Service/[^/]+/IPv4") {
            let v4 = dictionary(key)
            guard let iface = v4["InterfaceName"] as? String, config.interfaces.contains(iface) else { continue }
            var path = PathObservation()
            path.interface = iface
            path.gateway4 = v4["Router"] as? String ?? ""
            path.linkActive = dictionary("State:/Network/Interface/\(iface)/Link")["Active"] as? Bool == true
            let v6 = dictionary(String(key.dropLast(4)) + "IPv6")
            if v6["InterfaceName"] as? String == iface {
                let router = (v6["Router"] as? String ?? "").components(separatedBy: "%")[0]
                path.gateway6 = canonicalIP(router) ?? router
            }
            if path.linkActive && config.trustedRouters.contains(where: { $0.ipv4 == path.gateway4 }) {
                path.mac4 = gatewayMAC(path.gateway4, on: iface)
                if let ipv6 = path.trustedRouter(in: config)?.ipv6, path.gateway6 == ipv6 {
                    path.mac6 = parseNDP(run("/usr/sbin/ndp", ["-n", "\(ipv6)%\(iface)"]).output,
                                         gateway: ipv6, interface: iface)
                }
            }
            // Prefer a service that actually identifies a trusted router.
            if byInterface[iface] == nil || path.trusted4(in: config) { byInterface[iface] = path }
        }
        observation.paths = byInterface.values.sorted { $0.interface < $1.interface }

        for serviceID in surgeServiceIDs() {
            observation.surgeIdentity = true
            guard SCNetworkConnectionCreateWithServiceID(nil, serviceID as CFString, nil, nil)
                .map({ SCNetworkConnectionGetStatus($0) == .connected }) == true else { continue }
            observation.surgeConnected = true
            for family in ["IPv4", "IPv6"] {
                if let name = dictionary("State:/Network/Service/\(serviceID)/\(family)")["InterfaceName"] as? String {
                    observation.surgeInterface = name
                    break
                }
            }
            if !observation.surgeInterface.isEmpty { break }
        }
        return observation
    }

    func surgeServiceIDs() -> [String] {
        guard config.surge.enabled else { return [] }
        return keys("Setup:/Network/Service/[^/]+/VPN")
            .filter { dictionary($0)["NEProviderBundleIdentifier"] as? String == config.surge.providerBundleID }
            .map { $0.components(separatedBy: "/")[3] }
    }

    /// The parts of the dynamic store that decide which exceptions apply.
    /// Read without spawning processes, so it is cheap enough for every
    /// notification.
    public func networkSnapshot() -> [String: [String: Any]] {
        var snapshot: [String: [String: Any]] = [:]
        for key in keys("State:/Network/Service/[^/]+/IPv4") {
            let v4 = dictionary(key)
            guard let iface = v4["InterfaceName"] as? String, config.interfaces.contains(iface) else { continue }
            snapshot[key] = v4
            let v6Key = String(key.dropLast(4)) + "IPv6"
            snapshot[v6Key] = dictionary(v6Key)
        }
        for iface in config.interfaces {
            let key = "State:/Network/Interface/\(iface)/Link"
            snapshot[key] = dictionary(key)
        }
        for serviceID in surgeServiceIDs() {
            let status = SCNetworkConnectionCreateWithServiceID(nil, serviceID as CFString, nil, nil)
                .map { SCNetworkConnectionGetStatus($0).rawValue } ?? -1
            snapshot["Surge:\(serviceID)"] = ["Status": status]
            for family in ["IPv4", "IPv6"] {
                let key = "State:/Network/Service/\(serviceID)/\(family)"
                snapshot[key] = dictionary(key)
            }
        }
        return snapshot
    }

    // MARK: Records

    func log(_ message: String) {
        print("\(ISO8601DateFormatter().string(from: Date())) \(message)")
        fflush(stdout)
    }

    func incident(_ kind: String, _ message: String) {
        incidents.append(["id": UUID().uuidString, "date": Date().timeIntervalSince1970, "kind": kind, "message": message])
        incidents = Array(incidents.suffix(50))
        if let data = try? JSONSerialization.data(withJSONObject: incidents, options: [.sortedKeys]) {
            try? data.write(to: URL(fileURLWithPath: Layout.incidentsPath), options: .atomic)
        }
    }

    func writeStatus(_ observation: Observation, errors: [String]) {
        let paths: [[String: Any]] = observation.paths.map { p in
            ["interface": p.interface, "linkActive": p.linkActive,
             "gatewayIPv4": p.gateway4, "gatewayIPv6": p.gateway6,
             "observedMACv4": p.mac4, "observedMACv6": p.mac6,
             "routerIPv4Allowed": p.trusted4(in: config), "routerIPv6Allowed": p.trusted6(in: config)]
        }
        let surgeInterface = observation.permittedSurgeInterface(in: config)
        var status: [String: Any] = [
            "healthy": errors.isEmpty, "lastError": errors.joined(separator: "; "), "version": version,
            "protectedNetworks": config.protectedNetworks, "recoveryCount": recoveryCount, "paths": paths,
            "routerIPv4Allowed": observation.paths.contains { $0.trusted4(in: config) },
            "routerIPv6Allowed": observation.paths.contains { $0.trusted6(in: config) },
            "surge": ["enabled": config.surge.enabled, "connected": observation.surgeConnected,
                      "allowedInterface": surgeInterface ?? ""],
        ]
        let content = (try? JSONSerialization.data(withJSONObject: status, options: [.sortedKeys])) ?? Data()
        guard content != lastStatus || tick % 30 == 0 else { return }
        status["updatedAt"] = ISO8601DateFormatter().string(from: Date())
        if let data = try? JSONSerialization.data(withJSONObject: status, options: [.prettyPrinted, .sortedKeys]) {
            try? data.write(to: URL(fileURLWithPath: Layout.statusPath), options: .atomic)
        }
        lastStatus = content
    }

    // MARK: Main loop

    /// One reconciliation pass. `revoke` drops all exceptions first, which is
    /// what a network change requires until the new path is verified.
    public func cycle(revoke: Bool = false) {
        // Process.waitUntilExit runs this run loop. Coalesce callbacks instead of
        // letting them overwrite snapshots while another cycle is using them.
        if cycleBusy { pendingRevoke = pendingRevoke || revoke; return }
        cycleBusy = true
        defer {
            cycleBusy = false
            if pendingRevoke {
                pendingRevoke = false
                DispatchQueue.main.async { self.cycle(revoke: true) }
            }
        }
        var errors: [String] = []
        var observation = Observation()
        if revoke { do { try loadBlocked() } catch { errors.append(String(describing: error)) } }
        do {
            try repairLive()
            try enable()
            observation = observe()
            let desired = rules(for: observation, config: config)
            let live = try pfctl(["-a", Layout.anchor, "-sr"])
            let altered = !lastRules.isEmpty && live != liveSnapshot
            if altered {
                let evidence: [String: Any] = ["date": ISO8601DateFormatter().string(from: Date()),
                                               "expected": liveSnapshot, "observed": live]
                if let data = try? JSONSerialization.data(withJSONObject: evidence, options: [.sortedKeys, .prettyPrinted]) {
                    try? data.write(to: URL(fileURLWithPath: Layout.ruleDiffPath), options: .atomic)
                }
            }
            if desired != lastRules || altered { try load(desired) }
            if altered { incident("repaired", "Anchor rules were changed or removed; restored.") }
        } catch {
            errors.append(String(describing: error))
            // Keep running and retry; fall back to blocking wherever possible.
            try? loadBlocked()
            observation = Observation()
        }
        if tick % 10 == 0 {
            do {
                if try repairDisk() {
                    recoveryCount += 1
                    incident("repaired", "PF entry in /etc/pf.conf was missing; restored.")
                    log("Restored persistent PF entry")
                }
            } catch { errors.append(String(describing: error)) }
        }
        let message = errors.joined(separator: "; ")
        if message != lastError {
            incident(message.isEmpty ? "recovered" : "fault",
                     message.isEmpty ? "Protection checks are healthy again." : "Protection check failed: " + String(message.prefix(240)))
        }
        if message != lastError || (!message.isEmpty && tick % 30 == 0) {
            log(message.isEmpty ? "Protection healthy" : "Protection degraded: " + message)
            lastError = message
        }
        writeStatus(observation, errors: errors)
    }

    /// Called for every dynamic-store notification. Exceptions are revoked
    /// first only when the state they depend on changed; unrelated
    /// notifications (DHCP renewals, other interfaces) leave them alone.
    public func networkChanged() {
        let fingerprint = networkFingerprint(networkSnapshot())
        guard fingerprint != lastFingerprint else { return }
        lastFingerprint = fingerprint
        cycle(revoke: true)
    }

    /// Records the current state as the baseline for `networkChanged`.
    public func recordNetworkState() { lastFingerprint = networkFingerprint(networkSnapshot()) }

    public func watchdog() {
        if cycleBusy { return }
        tick += 1
        if tick % 60 == 0 { rotateLogs() }
        cycle()
    }

    public func rotateLogs() {
        for name in Layout.logNames {
            let path = Layout.base + "/" + name
            let size = (try? FileManager.default.attributesOfItem(atPath: path)[.size] as? NSNumber)?.intValue ?? 0
            if size < 1_048_576 { continue }
            fflush(stdout); fflush(stderr)
            try? FileManager.default.removeItem(atPath: path + ".3")
            for n in stride(from: 2, through: 1, by: -1) {
                try? FileManager.default.moveItem(atPath: path + ".\(n)", toPath: path + ".\(n + 1)")
            }
            guard rename(path, path + ".1") == 0 else { continue }
            if name == "service.log" { _ = freopen(path, "a", stdout) } else { _ = freopen(path, "a", stderr) }
            chmod(path, 0o644)
        }
    }
}
