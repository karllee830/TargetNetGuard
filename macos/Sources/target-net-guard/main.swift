import Darwin
import Foundation
import SystemConfiguration
import TargetNetGuardCore

let usage = """
Usage: target-net-guard <command> [--config PATH]

Commands:
  run            Run the daemon (root; started by launchd).
  check-config   Validate the config and print the fallback rules.
  blocked        Print the fallback rules (no exceptions).
  inspect        Print the rules for the current network state.
  version        Print the version.

The config defaults to \(Layout.configPath).
"""

var arguments = Array(CommandLine.arguments.dropFirst())
var configPath = Layout.configPath
if let i = arguments.firstIndex(of: "--config") {
    guard i + 1 < arguments.count else { fputs(usage + "\n", stderr); exit(2) }
    configPath = arguments[i + 1]
    arguments.removeSubrange(i...(i + 1))
}
guard arguments.count == 1 else { fputs(usage + "\n", stderr); exit(2) }

func loadConfig() -> Config {
    do { return try Config.load(from: configPath) } catch {
        fputs("Config error: \(error)\n", stderr)
        exit(1)
    }
}

/// The daemon instance that network-change notifications are delivered to.
var activeGuard: Guard?

func makeStore() -> SCDynamicStore? {
    SCDynamicStoreCreate(nil, "TargetNetGuard" as CFString, { _, _, _ in activeGuard?.networkChanged() }, nil)
}

switch arguments[0] {
case "version":
    print(version)

case "blocked":
    print(blockedRules(config: loadConfig()), terminator: "")

case "check-config":
    let config = loadConfig()
    print("Config OK: \(config.protectedNetworks.count) networks, \(config.trustedRouters.count) trusted routers, Surge \(config.surge.enabled ? "on" : "off")")
    print(blockedRules(config: config), terminator: "")

case "inspect":
    if getuid() != 0 {
        fputs("Warning: not running as root. macOS hides ARP entries from this process, so every router will look untrusted. Use sudo.\n", stderr)
    }
    let service = Guard(config: loadConfig())
    service.store = makeStore()
    print(rules(for: service.observe(), config: service.config), terminator: "")

case "run":
    guard getuid() == 0 else { fputs("Run as root.\n", stderr); exit(1) }
    let config: Config
    do { config = try Config.load(from: configPath) } catch {
        // Without a usable config, keep whatever fallback is on disk loaded and
        // let launchd retry later.
        fputs("Config error: \(error)\n", stderr)
        if FileManager.default.fileExists(atPath: Layout.blockedPath) {
            _ = run("/sbin/pfctl", ["-a", Layout.anchor, "-f", Layout.blockedPath])
        }
        sleep(30)
        exit(1)
    }
    let service = Guard(config: config)
    activeGuard = service
    guard let store = makeStore() else { fputs("Cannot open SCDynamicStore.\n", stderr); exit(1) }
    service.store = store
    service.rotateLogs()
    service.recordNetworkState()
    service.cycle(revoke: true)
    _ = SCDynamicStoreSetNotificationKeys(store, nil, ["State:/Network/.*", "Setup:/Network/Service/.*"] as CFArray)
    let source = SCDynamicStoreCreateRunLoopSource(nil, store, 0)!
    CFRunLoopAddSource(CFRunLoopGetMain(), source, .defaultMode)
    let timer = Timer.scheduledTimer(withTimeInterval: Guard.watchdogInterval, repeats: true) { _ in service.watchdog() }
    // Stopping the daemon leaves the fallback loaded: protection outlives it.
    var signalSources: [DispatchSourceSignal] = []
    for sig in [SIGTERM, SIGINT] {
        signal(sig, SIG_IGN)
        let s = DispatchSource.makeSignalSource(signal: sig, queue: .main)
        s.setEventHandler { try? service.loadBlocked(); exit(0) }
        s.resume()
        signalSources.append(s)
    }
    withExtendedLifetime((timer, signalSources)) { RunLoop.main.run() }

default:
    fputs(usage + "\n", stderr)
    exit(2)
}
