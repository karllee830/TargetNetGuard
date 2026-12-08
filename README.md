# TargetNetGuard

Keeps a set of destination networks reachable **only through a proxy path you
trust**, and blocks every direct connection to them — including when the proxy
is stopped, crashes, or a proxy rule falls back to `DIRECT`.

It has two independent parts:

| Part | Where it runs | Allows the protected networks only via |
|---|---|---|
| [`router/`](router) | OpenWrt router running ShellCrash (Clash) | Clash (TCP redirect or the TUN interface) |
| [`macos/`](macos) | macOS, as a launchd daemon using PF | a trusted router (verified by gateway IP **and** MAC), and optionally the Surge enhanced-mode tunnel |

Both are fail-closed: the blocking rules exist on their own, and exceptions are
added on top only while the trusted path is verified.

## How it works

### Router

[`router/target-net-guard.sh`](router/target-net-guard.sh) inserts one rule per
network into `FORWARD` (LAN clients) and `OUTPUT` (the router itself):

```sh
iptables -I FORWARD 1 -d <network> ! -o utun -m comment --comment target-net-guard -j REJECT
```

- TCP that Clash redirects is addressed to the local listener, so it never
  matches.
- TUN traffic leaves through `utun` and is accepted.
- Anything else heading for a protected network — Clash stopped, or a `DIRECT`
  rule — is rejected.

The script is registered as a firewall include, so it is reapplied on every
firewall start or reload. It does not depend on Clash running.

### macOS

The daemon owns a PF anchor that always ends with block rules for the protected
networks. It adds `pass` rules in front of them only when:

- **Trusted router**: the default route of an allowed interface goes to a
  configured router whose ARP-resolved MAC matches. Traffic is pinned to that
  gateway with `route-to`. IPv6 additionally requires the configured link-local
  router address and a matching NDP entry; without it, IPv6 stays blocked.
- **Surge** (optional): the Surge enhanced-mode VPN service is connected, and
  traffic leaves through its `utun` interface. Surge's own `DIRECT` connections
  go out on the physical interface and remain blocked.

It also keeps the protection in place when the system interferes:

- When the network state an exception depends on changes (gateway, its MAC,
  addresses, link state, Surge connection), the exceptions are dropped first,
  then re-evaluated. Unrelated notifications leave them alone, so open
  connections are not cut by, for example, a DHCP renewal.
- A check every two seconds catches changes that raise no notification, such
  as PF being reloaded or disabled.
- The anchor is re-attached if the live root ruleset is reloaded, PF is
  re-enabled if turned off, and the entry in `/etc/pf.conf` is restored if a
  macOS update resets the file.
- `/etc/pf.conf` loads a block-only fallback at boot, before the daemon starts.
- Stopping the daemon leaves the block-only rules loaded.

## Configuration

### macOS

Copy [`config/example.json`](config/example.json) and fill in your values.
Files named `*.local.json` are git-ignored; keep real addresses there.

```json
{
  "protectedNetworks": ["203.0.113.0/24", "2001:db8::/32"],
  "interfaces": ["en0", "en1"],
  "trustedRouters": [
    { "ipv4": "192.0.2.1", "mac": "02:00:00:00:00:01", "ipv6": "fe80::1" }
  ],
  "surge": { "enabled": false }
}
```

| Key | Meaning |
|---|---|
| `protectedNetworks` | CIDR networks, IPv4 and IPv6 mixed. Host bits must be zero; addresses are normalised, so other spellings of the same network count as duplicates. |
| `interfaces` | Physical interfaces on which a trusted router may be recognised. Tunnels are not allowed. |
| `trustedRouters` | Gateways that enforce the same policy themselves. `ipv6` is the router's link-local address without `%scope`; omit it to keep IPv6 blocked. |
| `surge.enabled` | Allow the Surge enhanced-mode tunnel. `surge.providerBundleID` overrides the Network Extension bundle ID. |

Only list a router as trusted if it runs the router part (or an equivalent
policy); otherwise connecting through it is a direct connection.

To find a gateway's MAC address:

```sh
route -n get default | grep gateway
arp -n <gateway-ip>
```

### Router

One network per line in a plain text file (see
[`router/networks.example`](router/networks.example)). Entries are normalised
the way iptables reports them, and an invalid entry aborts the run before any
rule changes. Keep the list in sync with the macOS config.

Check a file without changing any rule:

```sh
NETWORKS_FILE=networks.local sh target-net-guard.sh --check
```

## Install

### macOS

Requires Xcode or the Swift toolchain.

```sh
sudo macos/install.sh config/my-mac.local.json
```

This builds the daemon, installs it under
`/Library/Application Support/TargetNetGuard`, registers the launchd daemon
`local.target-net-guard`, and waits until it reports healthy. Run it again after
changing the config. An older install of the same program under another launchd
label is stopped and replaced without a gap. If the new daemon does not report
healthy within 30 seconds, the previous install (kept in `previous/`) is
restored.

Check the state:

```sh
sudo cat '/Library/Application Support/TargetNetGuard/status.json'
sudo pfctl -a local.target-net-guard -sr
sudo '/Library/Application Support/TargetNetGuard/target-net-guard' inspect
```

`inspect` needs root: macOS hides the ARP table from processes without
local network access, which makes every router look untrusted.

Uninstall (keeps config and logs unless `--purge` is given):

```sh
sudo '/Library/Application Support/TargetNetGuard/uninstall.sh'
```

### Router

Copy the `router/` directory and your networks file to the router, then on the
router:

```sh
sh install.sh networks.local
```

Uninstall with `sh /data/target-net-guard-uninstall.sh`.

## Development

```sh
cd macos
swift build
swift test
```

## Limitations

- Protection is by destination IP. Endpoints outside the listed networks are
  not covered, and the list is not updated automatically.
- A MAC address check prevents accidental matches (another network using the
  same gateway IP), not a device deliberately impersonating the router.
- Network changes are detected through notifications and a two-second check;
  there is a short window before exceptions are dropped.
- Anyone with root can remove the daemon and its rules.
