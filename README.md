# DNS Watchdog

A single-file, dependency-free Bash script that watches a machine's own network traffic for signs of **DNS poisoning / spoofing**, using `tcpdump` and POSIX `awk`. Works unmodified on both **macOS** and **Linux**.

It monitors plaintext DNS traffic (UDP + TCP port 53) on the host's active interface and flags packet patterns that are unusual in legitimate DNS activity. It cannot see encrypted DNS (DoH/DoT), which many browsers use.

## What it detects

| Signal | Why it matters |
|---|---|
| **Conflicting answers to the same DNS query** | The textbook signature of a poisoning attempt: an attacker races a forged answer against the real one, hoping the forged reply arrives first and gets cached. |
| **Answers from a different server than the one asked** | Your machine asked one server and another replied to that same query — possible forged answer. |
| **Answers with no matching outstanding query** | Includes answers with the wrong transaction ID, the sign of an attacker guessing IDs. UDP only; repeats from one server are limited to one alert every 30 seconds and counted in the summary. |
| **Default gateway MAC address changes mid-session** | A background watcher polls the ARP entry for your gateway every 5 seconds. ARP spoofing is the usual first step attackers take to position themselves for on-LAN DNS tampering. |

It also prints a one-time `[NOTICE]` for each DNS server in use that isn't in your configuration (`resolv.conf`, systemd-resolved, NetworkManager, or `scutil --dns` on macOS). This is often a VPN, a container or an app with its own DNS settings.

Every alert prints two parts:

- **`[TECHNICAL]`** — raw packet detail, for anyone investigating further
- **`[WHAT THIS MEANS]`** — a plain-language explanation of why it matters

All output is also written to a timestamped log file.

## Requirements

- `tcpdump` (preinstalled on macOS; on Linux install via your package manager, e.g. `sudo apt install tcpdump`)
- `awk` (preinstalled on both macOS and Linux — no `gawk` required)
- Root privileges (raw packet capture requires it)

## Installation

```bash
git clone https://github.com/microlaser/dns_watchdog.git
cd dns_watchdog
chmod +x dns_watchdog2.sh
```

## Usage

```bash
sudo ./dns_watchdog2.sh
```

By default the script auto-detects your active interface, default gateway, and configured DNS resolvers. Stop monitoring with `Ctrl+C`; a session summary prints on exit.

### Options

```
sudo ./dns_watchdog2.sh [-i INTERFACE] [-o LOGFILE]
sudo ./dns_watchdog2.sh -h
```

| Flag | Description |
|---|---|
| `-i INTERFACE` | Capture on a specific interface instead of the auto-detected default route (`any` for all interfaces on Linux) |
| `-o LOGFILE` | Write the session log to a specific path (default: `./dns_watchdog_<timestamp>.log`) |
| `-h` | Show help and exit |

### Example session

```
$ sudo ./dns_watchdog2.sh
=========================================================================
 DNS Watchdog — DNS poisoning / spoofing monitor
=========================================================================
Interface:         en0  (carries this host's LAN + WAN traffic)
Default gateway:   192.168.1.1  (MAC baseline: a4:5e:60:...)
Configured DNS:    1.1.1.1,8.8.8.8
Log file:          ./dns_watchdog_20260918_141200.log
...

[14:12:31] [ALERT] Conflicting DNS answers to the same query
  [TECHNICAL] txn=41221  query="A? example.com."  server=1.1.1.1  first_answer="a 6.6.6.6"  conflicting_answer="a 93.184.216.34"  times_asked=1
  [WHAT THIS MEANS] Your machine asked one DNS question once but got two DIFFERENT answers. ...
```

## How it works

1. `tcpdump -n -l` captures DNS traffic in real time, with hostname resolution disabled (`-n`) so output stays numeric and consistently parseable across BSD and GNU tcpdump builds.
2. A POSIX-only `awk` script (no `gawk`-specific features) tracks each outstanding query by client address and port, server, transaction ID and question. Entries expire after 15 seconds. Answers are compared by result code and records, ignoring record order.
3. A background loop separately polls the ARP entry for your default gateway, alerting if the MAC address behind it changes without explanation.

## Limitations

- This is a **heuristic monitor**, not a guarantee. A single isolated alert can be a false positive (e.g. a VPN switching resolvers mid-session, or a CDN returning multiple valid IPs). Repeated or clustered alerts are far more meaningful than a one-off.
- It cannot see DNS over HTTPS or DNS over TLS.
- An off-path attacker usually forges the real resolver's address, so spoofing shows up as conflicting or unmatched answers, not as an unfamiliar server.
- TCP messages split or combined across packets are not reassembled.
- It observes traffic on the host it runs on; it cannot see poisoning that occurs purely within a remote resolver's cache before an answer ever reaches this machine.
- Requires a live interface with a default route; unusual network setups (multiple default routes, unconventional resolv.conf configurations) may need `-i` specified manually.

## License

MIT (or update to match your preference).
