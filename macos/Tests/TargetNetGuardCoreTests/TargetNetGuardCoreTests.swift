import Foundation
import Testing
@testable import TargetNetGuardCore

// Documentation addresses only (RFC 5737 / RFC 3849).
let routerA = TrustedRouter(ipv4: "192.0.2.1", mac: "02:00:00:00:00:0a", ipv6: "fe80::a")
let routerB = TrustedRouter(ipv4: "198.51.100.1", mac: "02:00:00:00:00:0b")
let config = Config(
    protectedNetworks: ["203.0.113.0/24", "198.18.0.0/15", "2001:db8::/32"],
    interfaces: ["en0", "en1"],
    trustedRouters: [routerA, routerB],
    surge: SurgeSettings(enabled: true)
)

func path(_ router: TrustedRouter, on iface: String = "en0", withIPv6: Bool = true) -> PathObservation {
    var p = PathObservation()
    p.interface = iface
    p.linkActive = true
    p.gateway4 = router.ipv4
    p.mac4 = router.mac
    if withIPv6, let v6 = router.ipv6 {
        p.gateway6 = v6
        p.mac6 = router.mac
    }
    return p
}

func observation(_ paths: PathObservation...) -> Observation {
    var o = Observation()
    o.paths = paths
    return o
}

@Suite struct ConfigTests {
    @Test func parsesAndNormalises() throws {
        let json = #"""
        {"protectedNetworks": ["203.0.113.0/24", " 2001:db8::/32 "],
         "interfaces": ["en0"],
         "trustedRouters": [{"ipv4": "192.0.2.1", "mac": "2:0:0:0:0:A", "ipv6": ""}]}
        """#
        let c = try Config.parse(Data(json.utf8))
        #expect(c.protectedNetworks == ["203.0.113.0/24", "2001:db8::/32"])
        #expect(c.trustedRouters == [TrustedRouter(ipv4: "192.0.2.1", mac: "02:00:00:00:00:0a")])
        #expect(c.surge.enabled == false)
        #expect(c.ipv4Networks == ["203.0.113.0/24"] && c.ipv6Networks == ["2001:db8::/32"])
    }

    @Test(arguments: [
        #"{"protectedNetworks": []}"#,
        #"{"protectedNetworks": ["203.0.113.1/24"]}"#,
        #"{"protectedNetworks": ["2001:db8::1/32"]}"#,
        #"{"protectedNetworks": ["203.0.113.0/33"]}"#,
        #"{"protectedNetworks": ["203.0.113.0"]}"#,
        #"{"protectedNetworks": ["203.0.113.0/24", "203.0.113.0/24"]}"#,
        #"{"protectedNetworks": ["203.0.113.0/24"], "interfaces": ["utun3"]}"#,
        #"{"protectedNetworks": ["203.0.113.0/24"], "trustedRouters": [{"ipv4": "192.0.2.1", "mac": "02:00:00:00:00:0a"}]}"#,
        #"{"protectedNetworks": ["203.0.113.0/24"], "interfaces": ["en0"], "trustedRouters": [{"ipv4": "192.0.2.300", "mac": "02:00:00:00:00:0a"}]}"#,
        #"{"protectedNetworks": ["203.0.113.0/24"], "interfaces": ["en0"], "trustedRouters": [{"ipv4": "192.0.2.1", "mac": "02:00:00:00:0a"}]}"#,
        #"{"protectedNetworks": ["203.0.113.0/24"], "interfaces": ["en0"], "trustedRouters": [{"ipv4": "192.0.2.1", "mac": "02:00:00:00:00:0a", "ipv6": "fe80::a%en0"}]}"#,
    ])
    func rejectsInvalid(_ json: String) {
        #expect(throws: ConfigError.self) { try Config.parse(Data(json.utf8)) }
    }

    @Test func normalisesAddresses() throws {
        let json = #"""
        {"protectedNetworks": ["2001:0DB8::/32", "203.0.113.0/24"],
         "interfaces": ["en0"],
         "trustedRouters": [{"ipv4": "192.0.2.1", "mac": "02:00:00:00:00:0a", "ipv6": "FE80:0:0::A"}]}
        """#
        let c = try Config.parse(Data(json.utf8))
        #expect(c.protectedNetworks == ["2001:db8::/32", "203.0.113.0/24"])
        #expect(c.trustedRouters[0].ipv6 == "fe80::a")
        // Spellings of the same network count as duplicates.
        let dup = #"{"protectedNetworks": ["2001:db8::/32", "2001:0db8:0::/32"]}"#
        #expect(throws: ConfigError.self) { try Config.parse(Data(dup.utf8)) }
    }

    @Test func canonicalForms() {
        #expect(canonicalCIDR("2001:0DB8:0000::/32") == "2001:db8::/32")
        #expect(canonicalCIDR("203.0.113.0/24") == "203.0.113.0/24")
        #expect(canonicalIP("FE80::0:A") == "fe80::a")
        #expect(canonicalIP("not-an-ip") == nil)
    }

    @Test func canonicalNetworkCheck() {
        #expect(isCanonicalCIDR("0.0.0.0/0"))
        #expect(isCanonicalCIDR("198.18.0.0/15"))
        #expect(!isCanonicalCIDR("198.19.0.0/15"))
        #expect(isCanonicalCIDR("2001:db8::/32"))
        #expect(!isCanonicalCIDR("2001:db8:1::/32"))
        #expect(!isCanonicalCIDR("2001:db8::/032"))
    }
}

@Suite struct RuleTests {
    @Test func fallbackBlocksEverything() {
        let r = blockedRules(config: config)
        #expect(!r.contains("pass "))
        #expect(r.contains("block return out quick inet to { 203.0.113.0/24, 198.18.0.0/15 } label \"tng-block-v4\""))
        #expect(r.contains("block return out quick inet6 to { 2001:db8::/32 } label \"tng-block-v6\""))
    }

    @Test func omitsEmptyFamilies() {
        let v4only = Config(protectedNetworks: ["203.0.113.0/24"], interfaces: ["en0"], trustedRouters: [routerA])
        let r = rules(for: observation(path(routerA)), config: v4only)
        #expect(!r.contains("inet6"))
        #expect(!r.contains("{  }"))
    }

    @Test func trustedRouterPassesThroughFixedGateway() {
        let r = rules(for: observation(path(routerA)), config: config)
        #expect(r.contains("pass out quick on en0 route-to (en0 192.0.2.1) inet to { 203.0.113.0/24, 198.18.0.0/15 }"))
        #expect(r.contains("pass out quick on en0 route-to (en0 fe80::a%en0) inet6 to { 2001:db8::/32 }"))
        // Passes must precede the blocks for `quick` to work.
        #expect(r.range(of: "pass out")!.lowerBound < r.range(of: "block return")!.lowerBound)
    }

    @Test func routerWithoutIPv6KeepsIPv6Blocked() {
        let p = path(routerB)
        #expect(p.trusted4(in: config) && !p.trusted6(in: config))
        #expect(!rules(for: observation(p), config: config).contains("tng-router-en0-v6"))
        // An IPv6 router that happens to look like another trusted router does not count.
        var mixed = p
        mixed.gateway6 = "fe80::a"
        mixed.mac6 = routerA.mac
        #expect(!mixed.trusted6(in: config))
    }

    @Test func multipleInterfaces() {
        let r = rules(for: observation(path(routerA, on: "en1"), path(routerA, on: "en0")), config: config)
        #expect(r.components(separatedBy: "pass out").count == 5)
        #expect(r.range(of: "on en0")!.lowerBound < r.range(of: "on en1")!.lowerBound)
    }

    @Test func untrustedPaths() {
        var collision = path(routerA); collision.mac4 = "00:11:22:33:44:55"
        var missingARP = path(routerA); missingARP.mac4 = ""
        var otherGateway = path(routerA); otherGateway.gateway4 = "192.0.2.254"
        var crossed = path(routerA); crossed.mac4 = routerB.mac
        var down = path(routerA); down.linkActive = false
        let unlisted = path(routerA, on: "en5")
        let tunnel = path(routerA, on: "utun2")
        for p in [collision, missingARP, otherGateway, crossed, down, unlisted, tunnel] {
            #expect(!p.trusted4(in: config) && !p.trusted6(in: config))
            #expect(!rules(for: observation(p), config: config).contains("pass out"))
        }
    }

    @Test func surgeTunnel() {
        var o = Observation()
        o.surgeIdentity = true; o.surgeConnected = true; o.surgeInterface = "utun42"
        let r = rules(for: o, config: config)
        #expect(r.contains("pass out quick on utun42 inet to { 203.0.113.0/24, 198.18.0.0/15 } flags any no state label \"tng-surge-v4\""))
        #expect(r.contains("pass out quick on utun42 inet6 to { 2001:db8::/32 } flags any no state label \"tng-surge-v6\""))

        var disabled = config; disabled.surge.enabled = false
        #expect(!rules(for: o, config: disabled).contains("pass out"))
        var noIdentity = o; noIdentity.surgeIdentity = false
        var disconnected = o; disconnected.surgeConnected = false
        var physical = o; physical.surgeInterface = "en0"
        for bad in [noIdentity, disconnected, physical] {
            #expect(!rules(for: bad, config: config).contains("pass out"))
        }
    }
}

@Suite struct NeighborTests {
    @Test func arp() {
        #expect(parseARP("? (192.0.2.1) at 2:0:0:0:0:a on en0 ifscope [ethernet]", gateway: "192.0.2.1", interface: "en0") == routerA.mac)
        #expect(parseARP("? (192.0.2.1) at 2:0:0:0:0:a on en0 ifscope [ethernet]", gateway: "192.0.2.1", interface: "en1") == "")
        #expect(parseARP("? (192.0.2.1) at (incomplete) on en0", gateway: "192.0.2.1", interface: "en0") == "")
        #expect(parseARP("? (192.0.2.10) at 2:0:0:0:0:a on en0", gateway: "192.0.2.1", interface: "en0") == "")
    }

    @Test func ndp() {
        #expect(parseNDP("fe80::a%en0 2:0:0:0:0:a en0 30s R R", gateway: "fe80::a", interface: "en0") == routerA.mac)
        #expect(parseNDP("fe80::a%en1 2:0:0:0:0:a en1 30s R R", gateway: "fe80::a", interface: "en0") == "")
    }
}

@Suite struct PFConfTests {
    let pf = PFConf(anchor: "test.anchor", blockedPath: "/tmp/blocked.pf")
    let defaultRoot = "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"

    @Test func liveEntryIsFirstAndIdempotent() throws {
        let repaired = try pf.addEntry(defaultRoot, disk: false)
        #expect(pf.hasFirstEntry(repaired))
        #expect(!pf.hasFirstEntry(defaultRoot))
        #expect(try pf.addEntry(repaired, disk: false) == repaired)
    }

    @Test func keepsOtherRules() throws {
        let custom = defaultRoot + "pass out on lo0 all no state\n"
        #expect(try pf.addEntry(custom, disk: false).contains("pass out on lo0 all no state"))
    }

    @Test func diskEntryLoadsFallback() throws {
        let disk = try pf.addEntry(defaultRoot, disk: true)
        #expect(disk.contains("load anchor \"test.anchor\" from \"/tmp/blocked.pf\""))
        #expect(try pf.addEntry(disk, disk: true) == disk)
        #expect(pf.hasFirstEntry(disk))
    }

    @Test func diskEntryReplacesWholeMarkedBlock() throws {
        let legacy = "\(PFConf.beginMarker)\nanchor \"old.anchor\" quick\n\(PFConf.endMarker)\n" + defaultRoot
        let disk = try pf.addEntry(legacy, disk: true)
        #expect(!disk.contains("old.anchor"))
    }

    @Test func malformedMarkers() {
        #expect(throws: GuardError.self) { try pf.addEntry(PFConf.beginMarker + "\n", disk: true) }
        #expect(throws: GuardError.self) { try pf.addEntry(PFConf.endMarker + "\n", disk: true) }
    }
}

@Suite struct FingerprintTests {
    let base: [String: [String: Any]] = [
        "State:/Network/Service/S1/IPv4": ["InterfaceName": "en0", "Router": "192.0.2.1", "Addresses": ["192.0.2.10"],
                                           "ARPResolvedHardwareAddress": "02:00:00:00:00:0a", "SubnetMasks": ["255.255.255.0"]],
        "State:/Network/Service/S1/IPv6": ["InterfaceName": "en0", "Router": "fe80::a", "Addresses": ["2001:db8::1"]],
        "State:/Network/Interface/en0/Link": ["Active": true],
        "Surge:S2": ["Status": 0],
    ]

    func changed(_ key: String, _ field: String, _ value: Any?) -> String {
        var s = base
        s[key]?[field] = value
        return networkFingerprint(s)
    }

    @Test func ignoresUnrelatedFields() {
        let fp = networkFingerprint(base)
        #expect(changed("State:/Network/Service/S1/IPv4", "SubnetMasks", ["255.255.0.0"]) == fp)
        // Temporary IPv6 addresses rotate without any change of path.
        #expect(changed("State:/Network/Service/S1/IPv6", "Addresses", ["2001:db8::2"]) == fp)
    }

    @Test func detectsPathChanges() {
        let fp = networkFingerprint(base)
        #expect(changed("State:/Network/Service/S1/IPv4", "Router", "192.0.2.254") != fp)
        #expect(changed("State:/Network/Service/S1/IPv4", "ARPResolvedHardwareAddress", "02:00:00:00:00:0b") != fp)
        #expect(changed("State:/Network/Service/S1/IPv4", "Addresses", ["198.51.100.10"]) != fp)
        #expect(changed("State:/Network/Service/S1/IPv6", "Router", nil) != fp)
        #expect(changed("State:/Network/Interface/en0/Link", "Active", false) != fp)
        #expect(changed("Surge:S2", "Status", 1) != fp)
        var gone = base
        gone["State:/Network/Service/S1/IPv4"] = nil
        #expect(networkFingerprint(gone) != fp)
    }
}

@Suite struct GuardTests {
    @Test func reentrantCallbackIsCoalesced() {
        let service = Guard(config: config)
        service.cycleBusy = true
        service.liveSnapshot = "unchanged"
        service.cycle(revoke: true)
        service.watchdog()
        #expect(service.pendingRevoke)
        #expect(service.liveSnapshot == "unchanged")
        #expect(service.tick == 0)
    }
}
