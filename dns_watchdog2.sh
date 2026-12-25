#!/usr/bin/env bash
#
# dns_watchdog.sh — Cross-platform (macOS + Linux) DNS poisoning / spoofing monitor
#
# Watches plaintext DNS traffic (UDP + TCP port 53) on one network interface.
#
# Detects, in real time:
#   1. Conflicting answers to the same DNS query (classic poisoning "race")
#   2. Answers from a different server than the one that was asked, and
#      answers that match no outstanding query (e.g. transaction-ID guessing)
#   3. Changes to the default gateway's MAC address (ARP spoofing precursor)
# It also prints a one-time [NOTICE] for each DNS server that is in use but is
# not part of this machine's DNS configuration.
#
# It cannot see encrypted DNS (DoH/DoT), nor poisoning inside a remote resolver.
#
# Usage:
#   sudo ./dns_watchdog.sh [-i interface] [-o logfile]
#
# Requires: tcpdump, awk, root/sudo privileges (raw packet capture).

set -u

OS="$(uname -s)"
IFACE=""
LOGFILE=""
GATEWAY_MAC_CHECK_INTERVAL=5   # seconds between gateway MAC checks
QUERY_TIMEOUT=15               # seconds a query stays "outstanding"
STARTUP_GRACE=5                # seconds before unmatched answers are reported
REPEAT_INTERVAL=30             # seconds between unmatched-answer alerts per server

usage() {
    cat <<'USAGE'
dns_watchdog.sh — monitor this machine's traffic for signs of DNS poisoning

Usage:
  sudo ./dns_watchdog.sh [-i INTERFACE] [-o LOGFILE]
  sudo ./dns_watchdog.sh -h

Options:
  -i INTERFACE   Network interface to capture on (default: the interface of
                 the default route). On Linux, "any" captures on all of them.
  -o LOGFILE     Path to write the session log (default: ./dns_watchdog_<timestamp>.log)
  -h             Show this help and exit

Press Ctrl+C to stop monitoring; a session summary is printed on exit.
USAGE
}

while getopts "i:o:h" opt; do
    case "$opt" in
        i) IFACE="$OPTARG" ;;
        o) LOGFILE="$OPTARG" ;;
        h) usage; exit 0 ;;
        *) usage >&2; exit 1 ;;
    esac
done

# ---------------------------------------------------------------------------
# Preflight checks
# ---------------------------------------------------------------------------

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: this script needs root privileges to capture raw packets." >&2
    echo "Re-run as:  sudo $0 $*" >&2
    exit 1
fi

if ! command -v tcpdump >/dev/null 2>&1; then
    echo "ERROR: tcpdump not found." >&2
    case "$OS" in
        Linux) echo "  Install it with: sudo apt install tcpdump   (or your distro's equivalent)" >&2 ;;
        Darwin) echo "  tcpdump ships with macOS by default; check your PATH." >&2 ;;
    esac
    exit 1
fi

if ! command -v awk >/dev/null 2>&1; then
    echo "ERROR: awk not found." >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Interface / gateway / DNS server discovery
# ---------------------------------------------------------------------------

# Print the word following keyword $1 on the first default-route line of stdin.
route_word() {
    awk -v key="$1" '/^default/ {
        for (i = 2; i < NF; i++) if ($i == key) { print $(i + 1); exit }
    }'
}

detect_interface() {
    case "$OS" in
        Darwin) route -n get default 2>/dev/null | awk '/interface: / {print $2; exit}' ;;
        Linux)
            {
                ip route show default 2>/dev/null
                ip -6 route show default 2>/dev/null
            } | route_word dev
            ;;
    esac
}

detect_gateway() {
    case "$OS" in
        Darwin) route -n get default 2>/dev/null | awk '/gateway: / {print $2; exit}' ;;
        Linux)
            if [ "$IFACE" = "any" ]; then
                ip route show default 2>/dev/null | route_word via
            else
                ip route show default dev "$IFACE" 2>/dev/null | route_word via
            fi
            ;;
    esac
}

# Print the gateway's MAC, or nothing if it is unresolved or incomplete.
get_gw_mac() {
    case "$OS" in
        Darwin) arp -n "$1" 2>/dev/null ;;
        Linux)  ip neigh show "$1" 2>/dev/null ;;
    esac | awk '{
        for (i = 1; i < NF; i++)
            if (($i == "lladdr" || $i == "at") && split($(i + 1), octet, ":") == 6) {
                print tolower($(i + 1)); exit
            }
    }'
}

# An ARP entry is only refreshed when something talks to the gateway.
poke_gateway() {
    case "$OS" in
        Darwin) ping -c1 -W1000 "$1" >/dev/null 2>&1 ;;   # -W is milliseconds
        *)      ping -c1 -W1 "$1" >/dev/null 2>&1 ;;      # -W is seconds
    esac
}

# resolv.conf often names only a local stub (127.0.0.53), so also collect the
# upstream servers that systemd-resolved, NetworkManager or macOS really use.
get_dns_servers() {
    {
        for f in /etc/resolv.conf /run/systemd/resolve/resolv.conf \
                 /run/NetworkManager/no-stub-resolv.conf; do
            [ -r "$f" ] && awk '$1 == "nameserver" {print $2}' "$f"
        done
        if [ "$OS" = "Darwin" ] && command -v scutil >/dev/null 2>&1; then
            scutil --dns 2>/dev/null | awk '/nameserver\[[0-9]+\]/ {print $3}'
        fi
    } | awk '{ sub(/%.*/, ""); $0 = tolower($0) }
             $0 != "" && !seen[$0]++ { out = out (out == "" ? "" : ",") $0 }
             END { print out }'
}

[ -n "$IFACE" ] || IFACE="$(detect_interface)"
if [ -z "$IFACE" ]; then
    echo "ERROR: could not auto-detect a network interface. Specify one with -i." >&2
    exit 1
fi

[ -n "$LOGFILE" ] || LOGFILE="./dns_watchdog_$(date +%Y%m%d_%H%M%S).log"
if ! : >>"$LOGFILE"; then
    echo "ERROR: cannot write to log file: $LOGFILE" >&2
    exit 1
fi

GATEWAY="$(detect_gateway)"
GATEWAY_MAC=""
if [ -n "$GATEWAY" ]; then
    poke_gateway "$GATEWAY"
    GATEWAY_MAC="$(get_gw_mac "$GATEWAY")"
fi
DNS_SERVERS="$(get_dns_servers)"

# If only local stubs are known (dnsmasq, unbound, ...), the real upstream
# servers are unknown, so "not in your configuration" would be meaningless.
CHECK_SERVERS="$(printf '%s\n' "$DNS_SERVERS" | awk -F, '{
    for (i = 1; i <= NF; i++) if ($i != "" && $i !~ /^127\./ && $i != "::1") ok = 1
} END { print ok + 0 }')"

# ---------------------------------------------------------------------------
# Working files and shutdown
# ---------------------------------------------------------------------------

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/dns_watchdog.XXXXXX")" || exit 1
AWK_SCRIPT="$WORKDIR/analyze.awk"
PID_FILE="$WORKDIR/tcpdump.pid"
STATUS_FILE="$WORKDIR/tcpdump.status"
ERR_FILE="$WORKDIR/tcpdump.err"
MAC_ALERTS="$WORKDIR/mac_alerts"
: >"$MAC_ALERTS"
ARP_WATCH_PID=""
STOPPING=0

# Stop only tcpdump. awk then reaches end of input and prints its summary.
stop_capture() {
    [ "$STOPPING" -eq 1 ] && return
    STOPPING=1
    printf '\nStopping DNS Watchdog...\n' | tee -a "$LOGFILE"
    tries=0
    while [ ! -s "$PID_FILE" ] && [ "$tries" -lt 20 ]; do
        sleep 0.1
        tries=$((tries + 1))
    done
    [ -s "$PID_FILE" ] && kill -TERM "$(cat "$PID_FILE")" 2>/dev/null
}

cleanup() {
    [ -n "$ARP_WATCH_PID" ] && kill "$ARP_WATCH_PID" 2>/dev/null
    rm -rf "$WORKDIR"
}
trap cleanup EXIT
trap stop_capture INT TERM HUP

# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

cat <<BANNER | tee -a "$LOGFILE"
=========================================================================
 DNS Watchdog — DNS poisoning / spoofing monitor
=========================================================================
Interface:        ${IFACE}
Default gateway:  ${GATEWAY:-unknown}  (MAC baseline: ${GATEWAY_MAC:-unknown})
Configured DNS:   ${DNS_SERVERS:-none detected}
Log file:         ${LOGFILE}

What this does, in plain terms:
  Every time this machine looks up a website's address, it sends a DNS
  question and gets a DNS answer back. This tool watches that traffic and
  flags patterns that are unusual in honest DNS activity — such as two
  different answers to the same question, or an answer nobody asked for.
  It also watches whether the hardware (MAC) address of your router
  suddenly changes, which is how attackers commonly position themselves
  to tamper with DNS on a local network.

  It cannot see encrypted DNS (DoH/DoT), which many browsers use.

Each alert below has two parts:
  [TECHNICAL]       — the raw packet detail, for someone investigating
  [WHAT THIS MEANS] — a plain-language explanation of why it matters

Press Ctrl+C to stop. A summary prints when you do.
=========================================================================
BANNER

if [ "$CHECK_SERVERS" -eq 0 ]; then
    echo "NOTE: could not determine your upstream DNS servers; notices about unconfigured servers are disabled." | tee -a "$LOGFILE"
fi

# ---------------------------------------------------------------------------
# Background: watch the gateway's MAC address for ARP-spoofing precursors
# ---------------------------------------------------------------------------

arp_watch() {
    gw="$1"
    baseline="$2"
    while true; do
        sleep "$GATEWAY_MAC_CHECK_INTERVAL" >/dev/null 2>&1
        poke_gateway "$gw"
        current="$(get_gw_mac "$gw")"
        [ -n "$current" ] || continue
        if [ -z "$baseline" ]; then
            baseline="$current"
            echo "NOTE: gateway MAC baseline established: $baseline" | tee -a "$LOGFILE"
        elif [ "$current" != "$baseline" ]; then
            echo x >>"$MAC_ALERTS"
            {
                printf '\n[%s] [ALERT] Default gateway MAC address changed\n' "$(date '+%H:%M:%S')"
                printf '  [TECHNICAL] gateway=%s  baseline_mac=%s  new_mac=%s\n' "$gw" "$baseline" "$current"
                printf '  [WHAT THIS MEANS] The hardware address answering for your router just changed. On most home or office networks this almost never happens by itself. It is the classic sign of ARP spoofing — attackers use it on a local network to insert themselves between you and your router, which is often the first step before rewriting DNS answers. If you did not just switch networks or replace your router, investigate immediately.\n'
            } | tee -a "$LOGFILE"
            baseline="$current"
        fi
    done
}

if [ -n "$GATEWAY" ]; then
    ( trap - INT TERM HUP EXIT; arp_watch "$GATEWAY" "$GATEWAY_MAC" ) &
    ARP_WATCH_PID=$!
else
    echo "NOTE: no default gateway found; ARP-spoofing checks are disabled for this session." | tee -a "$LOGFILE"
fi

# ---------------------------------------------------------------------------
# DNS packet analysis (POSIX awk only — no gawk-specific features)
#
# Input is `tcpdump -n -tt` text. Examples:
#   1700000000.1 IP 10.0.0.2.4000 > 1.1.1.1.53: 7+ [1au] A? example.com. (40)
#   1700000000.2 IP 1.1.1.1.53 > 10.0.0.2.4000: 7 1/0/1 A 192.0.2.1 (56)
#   1700000000.2 eth0  In  IP ...                            (with -i any)
#   ... Flags [P.], seq 1:26, ack 1, length 25 7+ A? example.com. (23)   (TCP)
# ---------------------------------------------------------------------------

cat >"$AWK_SCRIPT" <<'AWKEOF'
BEGIN {
    n = split(dns_servers, list, ",")
    for (i = 1; i <= n; i++) if (list[i] != "") expected[list[i]] = 1
    queries = responses = alerts = notices = muted = 0
}

function port_of(full,    parts, np) {
    np = split(full, parts, ".")
    return parts[np]
}

function addr_of(full) {
    return substr(full, 1, length(full) - length(port_of(full)) - 1)
}

# Epoch seconds -> local HH:MM:SS (strftime is not POSIX)
function clock(t,    s) {
    s = (int(t) + tz_offset) % 86400
    return sprintf("%02d:%02d:%02d", int(s / 3600), int((s % 3600) / 60), s % 60)
}

function forget(key) {
    delete q_time[key]; delete q_text[key]; delete q_tries[key]
    delete a_first[key]; delete a_seen[key]
}

function expire(    k) {
    for (k in q_time)   if (now - q_time[k] > timeout) forget(k)
    for (k in asked_at) if (now - asked_at[k] > timeout) { delete asked_at[k]; delete asked[k] }
    for (k in port_at)  if (now - port_at[k] > timeout) delete port_at[k]
}

# Reduce an answer to its result code plus sorted records, so that record
# order (round-robin DNS), packet size and section counts do not matter.
# Sets the global "truncated" when the TC flag is present.
function canonical(from,    i, j, head, body, recs, nr, tmp, code) {
    head = ""
    body = ""
    for (i = from; i <= NF; i++) {
        if ($i ~ /^[0-9]+\/[0-9]+\/[0-9]+$/) break
        head = head " " $i
    }
    for (i++; i <= NF; i++) {
        if (i == NF && $i ~ /^\([0-9]+\)$/) break
        body = body (body == "" ? "" : " ") $i
    }
    truncated = (head ~ /\|/)
    code = head
    gsub(/\[[^]]*\]/, "", code)
    gsub(/[^A-Za-z]/, "", code)
    nr = split(tolower(body), recs, ", ")
    for (i = 2; i <= nr; i++) {
        tmp = recs[i]
        for (j = i - 1; j >= 1 && recs[j] > tmp; j--) recs[j + 1] = recs[j]
        recs[j + 1] = tmp
    }
    body = ""
    for (i = 1; i <= nr; i++) body = body (i > 1 ? ", " : "") recs[i]
    if (code == "" && body == "") return "(no records)"
    return code (code != "" && body != "" ? " " : "") body
}

{
    # Locate the protocol word; -i any puts interface and direction before it.
    p = 0
    for (i = 2; i <= 4 && i <= NF; i++) if ($i == "IP" || $i == "IP6") { p = i; break }
    if (!p || NF < p + 5) next

    now = $1 + 0
    srcfull = $(p + 1)
    dstfull = $(p + 3)
    sub(/:$/, "", dstfull)
    f = p + 4
    tcp = 0

    if ($f == "Flags") {
        # DNS text, when the segment has any, follows "length N".
        tcp = 1
        for (i = f; i < NF; i++) if ($i == "length" && $(i + 1) ~ /^[0-9]+:?$/) break
        f = i + 2
        if (f > NF) next
    }
    if ($f !~ /^[0-9]/) next
    txnid = $f
    sub(/[^0-9].*$/, "", txnid)

    question = ""
    for (i = f + 1; i <= NF; i++) if ($i ~ /^[A-Za-z0-9-]+\?$/) {
        question = $i " " tolower($(i + 1))
        break
    }

    sport = port_of(srcfull)
    dport = port_of(dstfull)
    if (dport == "53" && sport == "53") is_query = (question != "")
    else is_query = (dport == "53")

    if (now - last_expire >= 1) { expire(); last_expire = now }
}

is_query {
    queries++
    if (question == "") next
    key = srcfull "|" dstfull "|" txnid
    if ((key in q_time) && q_text[key] == question) {
        q_tries[key]++                       # client is retrying
    } else {
        forget(key)                          # new question, possibly a reused ID
        q_text[key] = question
        q_tries[key] = 1
    }
    q_time[key] = now
    asked[srcfull "|" txnid] = addr_of(dstfull)
    asked_at[srcfull "|" txnid] = now
    port_at[srcfull "|" dstfull] = now
    next
}

{
    responses++
    server = addr_of(srcfull)
    key = dstfull "|" srcfull "|" txnid
    answer = canonical(f)

    # ---- Answer that does not belong to an outstanding query ----
    if (!(key in q_time)) {
        k = dstfull "|" txnid
        if ((k in asked) && asked[k] != server) {
            alerts++
            printf "\n[%s] [ALERT] DNS answer came from a different server than the one asked\n", clock(now)
            printf "  [TECHNICAL] txn=%s  asked=%s  answered_by=%s  client=%s  answer=\"%s\"\n", txnid, asked[k], server, dstfull, answer
            printf "  [WHAT THIS MEANS] Your machine sent a question to %s, but %s replied to it. That can indicate a forged answer. A misconfigured router or a DNS server with several addresses can also cause it.\n", asked[k], server
        } else if (!tcp && now - start_time >= grace) {
            # TCP is excluded: tcpdump cannot reassemble split or pipelined messages.
            if ((server in warned_at) && now - warned_at[server] < repeat_interval) {
                muted++
                held[server]++
            } else {
                alerts++
                why = ((dstfull "|" srcfull) in port_at) ? "wrong transaction ID for an outstanding query" : "no outstanding query from this client port"
                printf "\n[%s] [ALERT] DNS answer with no matching query\n", clock(now)
                printf "  [TECHNICAL] txn=%s  src=%s  client=%s  answer=\"%s\"  reason=\"%s\"  similar_since_last_alert=%d\n", txnid, srcfull, dstfull, answer, why, held[server]
                printf "  [WHAT THIS MEANS] An answer arrived for a question this monitor did not see your machine ask. A single one is usually a very late reply or a missed packet. Many in a short time, especially with the wrong transaction ID, suggest someone is guessing IDs to inject forged answers.\n"
                warned_at[server] = now
                held[server] = 0
            }
        }
        fflush()
        next
    }

    # ---- Your machine did ask this server, but it is not configured ----
    if (check_servers && !(server in expected) && !(server in noticed)) {
        noticed[server] = 1
        notices++
        printf "\n[%s] [NOTICE] Using a DNS server that is not in your configuration: %s\n", clock(now), server
        printf "  [TECHNICAL] query=\"%s\"  configured=%s\n", q_text[key], dns_servers
        printf "  [WHAT THIS MEANS] Something on this machine asked %s directly. This is often a VPN, a container or an app with its own DNS settings. If you do not recognize the server, find out which program is using it. Shown once per server.\n", server
    }

    # ---- Different answers to one query ----
    if (!truncated) {                        # truncated replies are retried over TCP
        if (!(key in a_first)) {
            a_first[key] = answer
            a_seen[key] = "\n" answer "\n"
        } else if (!index(a_seen[key], "\n" answer "\n")) {
            a_seen[key] = a_seen[key] answer "\n"
            alerts++
            printf "\n[%s] [ALERT] Conflicting DNS answers to the same query\n", clock(now)
            printf "  [TECHNICAL] txn=%s  query=\"%s\"  server=%s  first_answer=\"%s\"  conflicting_answer=\"%s\"  times_asked=%d\n", txnid, q_text[key], server, a_first[key], answer, q_tries[key]
            if (q_tries[key] > 1)
                printf "  [WHAT THIS MEANS] Your machine repeated a DNS question and got different answers. Sites that spread their traffic over many addresses can cause this when a question is repeated, but it can also mean a forged answer is racing the real one. Check whether you recognize the addresses.\n"
            else
                printf "  [WHAT THIS MEANS] Your machine asked one DNS question once but got two DIFFERENT answers. Legitimate DNS servers don't normally do this. It is the textbook sign of DNS poisoning, where an attacker races a forged answer against the real one. Either answer could be the forged one.\n"
        }
    }
    fflush()
}

END {
    mac = 0
    while ((getline line < mac_file) > 0) mac++
    status = ""
    getline status < status_file
    total = alerts + mac

    printf "\n=== DNS Watchdog session summary ===\n"
    printf "Queries observed:    %d\n", queries
    printf "Responses observed:  %d\n", responses
    printf "Alerts raised:       %d  (DNS: %d, gateway MAC: %d)\n", total, alerts, mac
    printf "Notices:             %d\n", notices
    if (muted) printf "Repeats not shown:   %d unmatched answers\n", muted

    if (status != "0")
        printf "WARNING: packet capture failed or ended early, so this session is incomplete.\n"
    if (total > 0)
        printf "Review the [ALERT] lines above. Repeated or clustered alerts are far more meaningful than a single isolated one.\n"
    else if (responses == 0)
        printf "No DNS answers were seen, so nothing can be concluded. Check the interface (-i); your DNS may also be encrypted (DoH/DoT) or served from a local cache.\n"
    else if (status == "0")
        printf "No signs of DNS poisoning were observed in the traffic captured.\n"
    fflush()
}
AWKEOF

# mawk also buffers its *input* unless told otherwise.
AWK_CMD=(awk)
if awk -W version </dev/null 2>&1 | grep -qi '^mawk'; then
    AWK_CMD=(awk -W interactive)
fi

TZ_OFFSET="$(date +%z | awk '{
    s = substr($0, 2, 2) * 3600 + substr($0, 4, 2) * 60
    print (substr($0, 1, 1) == "-") ? 86400 - s : s
}')"

# Run tcpdump, recording its PID, exit status and error output.
capture() {
    {
        # shellcheck disable=SC2016  # $$ and $1 belong to the inner sh
        sh -c 'echo "$$" >"$1"; shift; exec "$@"' sh "$PID_FILE" \
            tcpdump -n -l -tt -i "$IFACE" 'port 53' 2>&1 >&3 3>&- | cat >"$ERR_FILE"
        echo "${PIPESTATUS[0]}" >"$STATUS_FILE"
    } 3>&1
}

analyze() {
    "${AWK_CMD[@]}" \
        -v dns_servers="$DNS_SERVERS" -v check_servers="$CHECK_SERVERS" \
        -v timeout="$QUERY_TIMEOUT" -v grace="$STARTUP_GRACE" \
        -v repeat_interval="$REPEAT_INTERVAL" -v tz_offset="$TZ_OFFSET" \
        -v start_time="$(date +%s)" \
        -v mac_file="$MAC_ALERTS" -v status_file="$STATUS_FILE" \
        -f "$AWK_SCRIPT"
}

# Run in the background, immune to Ctrl+C, so that this shell can handle the
# signal at once and shut the pipeline down in order.
if [ "$STOPPING" -eq 0 ]; then
    (
        trap '' INT HUP
        trap - EXIT TERM
        capture | analyze | tee -a "$LOGFILE"
    ) &
    PIPELINE_PID=$!
    while kill -0 "$PIPELINE_PID" 2>/dev/null; do
        wait "$PIPELINE_PID" 2>/dev/null
    done
fi

STATUS="$(cat "$STATUS_FILE" 2>/dev/null)"
[ -f "$ERR_FILE" ] && cat "$ERR_FILE" >>"$LOGFILE"

if [ "${STATUS:-1}" != "0" ]; then
    {
        echo "ERROR: tcpdump stopped unexpectedly (exit status ${STATUS:-unknown}):"
        sed 's/^/  /' "$ERR_FILE" 2>/dev/null
    } >&2
    exit 1
fi

DROPPED="$(awk '/dropped by kernel/ {print $1; exit}' "$ERR_FILE")"
if [ "${DROPPED:-0}" -gt 0 ] 2>/dev/null; then
    echo "WARNING: the kernel dropped $DROPPED packets, so some DNS traffic was not analyzed." | tee -a "$LOGFILE"
fi
exit 0
