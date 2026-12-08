import Darwin
import Foundation

/// A gateway that is known to enforce the same policy itself, identified by
/// its address and link-layer address.
public struct TrustedRouter: Codable, Equatable {
    public var ipv4: String
    public var mac: String
    /// Link-local IPv6 router address. When absent, protected IPv6 networks
    /// stay blocked behind this router.
    public var ipv6: String?

    public init(ipv4: String, mac: String, ipv6: String? = nil) {
        self.ipv4 = ipv4
        self.mac = mac
        self.ipv6 = ipv6
    }
}

/// Exception for traffic that leaves through the Surge enhanced-mode tunnel.
public struct SurgeSettings: Codable, Equatable {
    public static let defaultProviderBundleID = "com.nssurge.surge-mac.ne"

    public var enabled: Bool
    public var providerBundleID: String

    public init(enabled: Bool, providerBundleID: String = SurgeSettings.defaultProviderBundleID) {
        self.enabled = enabled
        self.providerBundleID = providerBundleID
    }

    enum CodingKeys: String, CodingKey { case enabled, providerBundleID }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        providerBundleID = try c.decodeIfPresent(String.self, forKey: .providerBundleID)
            ?? SurgeSettings.defaultProviderBundleID
    }
}

public struct Config: Codable, Equatable {
    /// Destination networks in CIDR notation; IPv4 and IPv6 may be mixed.
    public var protectedNetworks: [String]
    /// Physical interfaces on which a trusted router may be recognised.
    public var interfaces: [String]
    public var trustedRouters: [TrustedRouter]
    public var surge: SurgeSettings

    public init(protectedNetworks: [String], interfaces: [String],
                trustedRouters: [TrustedRouter] = [], surge: SurgeSettings = SurgeSettings(enabled: false)) {
        self.protectedNetworks = protectedNetworks
        self.interfaces = interfaces
        self.trustedRouters = trustedRouters
        self.surge = surge
    }

    enum CodingKeys: String, CodingKey { case protectedNetworks, interfaces, trustedRouters, surge }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        protectedNetworks = try c.decode([String].self, forKey: .protectedNetworks)
        interfaces = try c.decodeIfPresent([String].self, forKey: .interfaces) ?? []
        trustedRouters = try c.decodeIfPresent([TrustedRouter].self, forKey: .trustedRouters) ?? []
        surge = try c.decodeIfPresent(SurgeSettings.self, forKey: .surge) ?? SurgeSettings(enabled: false)
    }

    public var ipv4Networks: [String] { protectedNetworks.filter { !$0.contains(":") } }
    public var ipv6Networks: [String] { protectedNetworks.filter { $0.contains(":") } }

    public static func load(from path: String) throws -> Config {
        let data: Data
        do { data = try Data(contentsOf: URL(fileURLWithPath: path)) } catch {
            throw ConfigError("Cannot read \(path): \(error.localizedDescription)")
        }
        return try parse(data)
    }

    public static func parse(_ data: Data) throws -> Config {
        let raw: Config
        do { raw = try JSONDecoder().decode(Config.self, from: data) } catch {
            throw ConfigError("Invalid JSON: \(error)")
        }
        return try raw.validated()
    }

    /// Returns a normalised copy, or throws on the first invalid value.
    public func validated() throws -> Config {
        var out = self
        out.protectedNetworks = try protectedNetworks.map { value in
            let net = value.trimmingCharacters(in: .whitespaces)
            guard let canonical = canonicalCIDR(net) else {
                throw ConfigError("protectedNetworks: \"\(value)\" is not a CIDR network address (host bits must be zero)")
            }
            return canonical
        }
        guard !out.protectedNetworks.isEmpty else { throw ConfigError("protectedNetworks must not be empty") }
        guard Set(out.protectedNetworks).count == out.protectedNetworks.count else {
            throw ConfigError("protectedNetworks contains duplicates")
        }

        for name in interfaces {
            guard name.range(of: "^[a-z]+[0-9]+$", options: .regularExpression) != nil else {
                throw ConfigError("interfaces: \"\(name)\" is not an interface name")
            }
            // Tunnels never identify a physical router.
            guard !name.hasPrefix("utun") else { throw ConfigError("interfaces: tunnel \"\(name)\" is not allowed") }
        }
        if !trustedRouters.isEmpty && interfaces.isEmpty {
            throw ConfigError("trustedRouters requires at least one entry in interfaces")
        }

        out.trustedRouters = try trustedRouters.map { router in
            guard isIPv4(router.ipv4), let ipv4 = canonicalIP(router.ipv4) else {
                throw ConfigError("trustedRouters: invalid ipv4 \"\(router.ipv4)\"")
            }
            let mac = normalizeMAC(router.mac)
            guard !mac.isEmpty else { throw ConfigError("trustedRouters: invalid mac \"\(router.mac)\"") }
            var ipv6 = router.ipv6?.trimmingCharacters(in: .whitespaces)
            if ipv6 == "" { ipv6 = nil }
            if let v6 = ipv6 {
                guard !v6.contains("%"), isIPv6(v6), let canonical = canonicalIP(v6) else {
                    throw ConfigError("trustedRouters: invalid ipv6 \"\(v6)\" (omit the %interface scope)")
                }
                ipv6 = canonical
            }
            return TrustedRouter(ipv4: ipv4, mac: mac, ipv6: ipv6)
        }

        if surge.enabled && surge.providerBundleID.isEmpty {
            throw ConfigError("surge.providerBundleID must not be empty")
        }
        return out
    }
}

public struct ConfigError: Error, CustomStringConvertible {
    public let description: String
    public init(_ description: String) { self.description = description }
}

public func isIPv4(_ s: String) -> Bool {
    var a = in_addr()
    return inet_pton(AF_INET, s, &a) == 1
}

public func isIPv6(_ s: String) -> Bool {
    var a = in6_addr()
    return inet_pton(AF_INET6, s, &a) == 1
}

/// The address in its canonical text form (IPv6 lower-case and compressed),
/// or nil when `s` is not an IPv4 or IPv6 address.
public func canonicalIP(_ s: String) -> String? {
    if s.contains(":") {
        var a = in6_addr()
        guard inet_pton(AF_INET6, s, &a) == 1 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &a, &buffer, socklen_t(buffer.count)) != nil else { return nil }
        return String(cString: buffer)
    }
    var a = in_addr()
    guard inet_pton(AF_INET, s, &a) == 1 else { return nil }
    var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
    guard inet_ntop(AF_INET, &a, &buffer, socklen_t(buffer.count)) != nil else { return nil }
    return String(cString: buffer)
}

/// `address/prefix` in canonical form, or nil unless `s` is a network address
/// with no bits set past the prefix. Canonical text makes duplicates and
/// comparisons exact.
public func canonicalCIDR(_ s: String) -> String? {
    let parts = s.split(separator: "/", omittingEmptySubsequences: false)
    guard parts.count == 2, let prefix = Int(parts[1]), String(prefix) == parts[1] else { return nil }
    let address = String(parts[0])
    let bytes: [UInt8]
    if address.contains(":") {
        var a = in6_addr()
        guard prefix >= 0 && prefix <= 128, inet_pton(AF_INET6, address, &a) == 1 else { return nil }
        bytes = withUnsafeBytes(of: &a) { Array($0) }
    } else {
        var a = in_addr()
        guard prefix >= 0 && prefix <= 32, inet_pton(AF_INET, address, &a) == 1 else { return nil }
        bytes = withUnsafeBytes(of: &a) { Array($0) }
    }
    for (i, byte) in bytes.enumerated() {
        let keep = max(0, min(8, prefix - i * 8))
        let mask: UInt8 = keep == 0 ? 0 : UInt8(truncatingIfNeeded: 0xFF << (8 - keep))
        if byte & ~mask != 0 { return nil }
    }
    guard let canonical = canonicalIP(address) else { return nil }
    return "\(canonical)/\(prefix)"
}

public func isCanonicalCIDR(_ s: String) -> Bool { canonicalCIDR(s) != nil }

/// Lower-case, zero-padded `aa:bb:cc:dd:ee:ff`, or "" when invalid.
public func normalizeMAC(_ value: String) -> String {
    let pieces = value.lowercased().split(separator: ":", omittingEmptySubsequences: false)
    guard pieces.count == 6 else { return "" }
    var bytes: [String] = []
    for piece in pieces {
        guard (1...2).contains(piece.count), let n = UInt8(piece, radix: 16) else { return "" }
        bytes.append(String(format: "%02x", n))
    }
    return bytes.joined(separator: ":")
}
