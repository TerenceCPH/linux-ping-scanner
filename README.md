# Prerequisites

No `nmap` installation is required. The script uses standard Linux utilities (`ping` from `iputils`, `ip`, `awk`, `grep`, `sed`, `tr`, and optional `flock`).

  

# Directory Layout

```
/var/log/ip_scanner/
├── ping_monitor.sh
├── input/
│   └── target_hosts.txt
└── output/
    ├── ping_targets.csv
    ├── ping_monitor_raw.log
    ├── ping_monitor_err.log
    └── ping_monitor.lock
```

# Installation

1. Create the directory structure:
    

Bash

```shell
sudo mkdir -p /var/log/ip_scanner/input /var/log/ip_scanner/output
```

2. Create `/var/log/ip_scanner/input/target_hosts.txt` with one IPv4 address per line (comments starting with `#` and blank lines are ignored; duplicates are deduplicated at runtime):
    

Bash

```shell
sudo nano /var/log/ip_scanner/input/target_hosts.txt
```

Example entries:

  

Plaintext

```
192.168.1.1
192.168.1.2
```

Alternatively:

  

Bash

```shell
printf '%s\n' 192.168.1.1 192.168.1.2 | sudo tee -a /var/log/ip_scanner/input/target_hosts.txt >/dev/null
```

Press `Ctrl+O`, `Enter`, then `Ctrl+X` to exit `nano`.

  

3. Create `/var/log/ip_scanner/ping_monitor.sh`:
    

Bash

```shell
sudo nano /var/log/ip_scanner/ping_monitor.sh
```

Paste the script below:

  

Bash

```shell
#!/usr/bin/env bash
set -u

# --- Configuration Variables ---
BASE_DIR="/var/log/ip_scanner"
INPUT_DIR="${BASE_DIR}/input"
OUTPUT_DIR="${BASE_DIR}/output"

# Input: Target IP address file (one IP per line)
TARGETS_FILE="${INPUT_DIR}/target_hosts.txt"
# Output: Structured CSV log file
OUT_CSV="${OUTPUT_DIR}/ping_targets.csv"
# Output: Raw ping output event log per scan run for troubleshooting
RAW_LOG="${OUTPUT_DIR}/ping_monitor_raw.log"
# Lock file for safe log appending
LOCK_FILE="${OUTPUT_DIR}/ping_monitor.lock"
# Network interface used to bind ping (-I) and check ARP/neighbor entries
IFACE="eth1"
# Recorded in SourceIP (and verified against IFACE if non-empty; ping does not spoof arbitrary -S)
SRC_IP="192.168.1.3"
# Per-host ping timeout in seconds (iputils ping)
PING_TIMEOUT=1
# Target scan cycle interval in seconds
INTERVAL=30
# Optional 24-hour active window (HH:MM, 00:00-23:59). Leave both empty to run indefinitely.
START_TIME="08:00"
END_TIME="22:00"

# --- Helper Functions ---
load_targets() {
  local file="$1"
  [ -r "$file" ] || return 1

  awk '
    {
      gsub(/\r/, "", $0)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
      sub(/#.*$/, "", $0)
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", $0)
      if ($0 != "" && !seen[$0]++) print $0
    }
  ' "$file"
}

sanitize_field() {
  printf '%s' "$1" | tr -d '\000-\037\177,'
}

append_locked() {
  if command -v flock >/dev/null 2>&1; then
    (
      flock -w 10 9 || exit 1
      cat
    ) 9>"$LOCK_FILE" >> "$1"
  else
    cat >> "$1"
  fi
}

is_valid_ipv4() {
  local ip="$1"
  [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  IFS='.' read -r o1 o2 o3 o4 <<< "$ip"
  for octet in "$o1" "$o2" "$o3" "$o4"; do
    [ "$octet" -ge 0 ] && [ "$octet" -le 255 ] || return 1
  done
  return 0
}

is_valid_hhmm_24h() {
  local t="$1"
  [[ "$t" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]
}

hhmm_to_minutes() {
  local t="$1"
  local hh="${t%%:*}"
  local mm="${t##*:}"
  echo $(( 10#$hh * 60 + 10#$mm ))
}

window_span_minutes() {
  local start_m end_m
  start_m="$(hhmm_to_minutes "$START_TIME")"
  end_m="$(hhmm_to_minutes "$END_TIME")"
  echo $(( (end_m - start_m + 1440) % 1440 ))
}

is_within_window() {
  local now_hhmm start_m end_m now_m
  now_hhmm="$(date '+%H:%M')"
  now_m="$(hhmm_to_minutes "$now_hhmm")"
  start_m="$(hhmm_to_minutes "$START_TIME")"
  end_m="$(hhmm_to_minutes "$END_TIME")"

  if [ "$start_m" -lt "$end_m" ]; then
    [ "$now_m" -ge "$start_m" ] && [ "$now_m" -lt "$end_m" ]
  elif [ "$start_m" -gt "$end_m" ]; then
    [ "$now_m" -ge "$start_m" ] || [ "$now_m" -lt "$end_m" ]
  else
    return 1
  fi
}

extract_latency_seconds() {
  local ping_out="$1"
  local ms
  ms="$(sed -n 's/.*time[=<]\([0-9.]*\) *ms.*/\1/p' <<< "$ping_out" | head -n1)"
  [ -n "$ms" ] || return 1
  awk -v ms="$ms" 'BEGIN { printf "%.6f", ms / 1000 }'
}

# --- Startup Validation ---
for cmd in ping awk ip grep sed tr; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: Required command '$cmd' not found." >&2
    exit 1
  fi
done

if ! [[ "$INTERVAL" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: INTERVAL must be a positive integer (got '$INTERVAL')." >&2
  exit 1
fi

if ! [[ "$PING_TIMEOUT" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: PING_TIMEOUT must be a positive integer (got '$PING_TIMEOUT')." >&2
  exit 1
fi

if [ -n "$SRC_IP" ] && ! is_valid_ipv4 "$SRC_IP"; then
  echo "ERROR: SRC_IP '$SRC_IP' is not a valid IPv4 address." >&2
  exit 1
fi

WINDOW_ENABLED=0
if [ -z "$START_TIME" ] && [ -z "$END_TIME" ]; then
  WINDOW_ENABLED=0
elif [ -n "$START_TIME" ] && [ -n "$END_TIME" ]; then
  if ! is_valid_hhmm_24h "$START_TIME"; then
    echo "ERROR: START_TIME '$START_TIME' must be in 24-hour HH:MM format (00:00-23:59)." >&2
    exit 1
  fi
  if ! is_valid_hhmm_24h "$END_TIME"; then
    echo "ERROR: END_TIME '$END_TIME' must be in 24-hour HH:MM format (00:00-23:59)." >&2
    exit 1
  fi
  span_min="$(window_span_minutes)"
  if [ "$span_min" -lt 1 ]; then
    echo "ERROR: START_TIME ('$START_TIME') and END_TIME ('$END_TIME') must have at least a 1-minute difference." >&2
    exit 1
  fi
  WINDOW_ENABLED=1
else
  echo "ERROR: Both START_TIME and END_TIME must be set together, or both left empty." >&2
  exit 1
fi

if ! ip link show "$IFACE" >/dev/null 2>&1; then
  echo "ERROR: Network interface '$IFACE' does not exist." >&2
  exit 1
fi

if [ -n "$SRC_IP" ] && ! ip -4 addr show dev "$IFACE" | grep -qE "inet ${SRC_IP}/"; then
  echo "WARNING: SRC_IP '$SRC_IP' is not currently assigned to '$IFACE'; ping will use the interface's active address." >&2
fi

mkdir -p "$INPUT_DIR" "$OUTPUT_DIR"

if [ ! -f "$TARGETS_FILE" ] || [ ! -r "$TARGETS_FILE" ]; then
  echo "ERROR: Target file '$TARGETS_FILE' does not exist or is not readable." >&2
  exit 1
fi

mapfile -t INITIAL_TARGETS < <(load_targets "$TARGETS_FILE")
if [ "${#INITIAL_TARGETS[@]}" -eq 0 ]; then
  echo "ERROR: '$TARGETS_FILE' contains 0 valid IP addresses. Refusing to run." >&2
  exit 1
fi

for ip in "${INITIAL_TARGETS[@]}"; do
  if ! is_valid_ipv4 "$ip"; then
    echo "ERROR: Invalid IPv4 entry '$ip' in '$TARGETS_FILE'. Refusing to run." >&2
    exit 1
  fi
done

if [ ! -f "$OUT_CSV" ]; then
  echo "Timestamp,RunID,PingResult,SourceIP,TargetIP,TargetMACAddress,HostState,LatencySeconds" > "$OUT_CSV"
fi
touch "$RAW_LOG" "$LOCK_FILE"

# --- Runtime Loop Variables ---
run_id=0

while true; do
  if [ "$WINDOW_ENABLED" -eq 1 ]; then
    if ! is_within_window; then
      pause_ts="$(date '+%Y-%m-%dT%H:%M:%S%z')"
      echo "INFO [${pause_ts}]: Outside active window (${START_TIME}-${END_TIME}). Pausing scans." >&2
      printf '=== %s | PAUSED (outside active window %s-%s) ===\n' "$pause_ts" "$START_TIME" "$END_TIME" | append_locked "$RAW_LOG"

      while ! is_within_window; do
        sleep 10
      done

      resume_ts="$(date '+%Y-%m-%dT%H:%M:%S%z')"
      echo "INFO [${resume_ts}]: Entered active window (${START_TIME}-${END_TIME}). Resuming scans." >&2
      printf '=== %s | RESUMED (inside active window %s-%s) ===\n' "$resume_ts" "$START_TIME" "$END_TIME" | append_locked "$RAW_LOG"
    fi
  fi

  run_id=$((run_id + 1))
  ts="$(date '+%Y-%m-%dT%H:%M:%S%z')"
  start_epoch="$(date +%s)"

  mapfile -t targets < <(load_targets "$TARGETS_FILE")
  valid_targets=()
  invalid_found=0

  for ip in "${targets[@]}"; do
    if is_valid_ipv4 "$ip"; then
      valid_targets+=("$ip")
    else
      echo "WARNING [RunID=${run_id}]: Skipping invalid IPv4 entry '$ip' in '$TARGETS_FILE'." >&2
      invalid_found=1
    fi
  done

  if [ "${#valid_targets[@]}" -eq 0 ]; then
    echo "[${ts}] ERROR [RunID=${run_id}]: '$TARGETS_FILE' has 0 valid IP addresses; skipping scan for this cycle." >&2
    printf '=== %s | RunID=%s | SKIPPED (0 valid targets in %s) ===\n' "$ts" "$run_id" "$TARGETS_FILE" | append_locked "$RAW_LOG"
    elapsed=$(( $(date +%s) - start_epoch ))
    sleep_for=$(( INTERVAL - elapsed ))
    [ "$sleep_for" -lt 1 ] && sleep_for=1
    sleep "$sleep_for"
    continue
  fi

  printf '=== %s | RunID=%s | iface=%s | targets=%s ===\n' "$ts" "$run_id" "$IFACE" "${#valid_targets[@]}" | append_locked "$RAW_LOG"

  safe_ts="$(sanitize_field "$ts")"
  safe_src="$(sanitize_field "$SRC_IP")"

  for target_ip in "${valid_targets[@]}"; do
    ping_out="$(command ping -n -c 1 -W "$PING_TIMEOUT" -I "$IFACE" "$target_ip" 2>&1)"
    rc=$?

    clean_ping_out="$(printf '%s\n' "$ping_out" | tr -d '\000\r')"
    {
      printf -- '--- %s (rc=%s) ---\n' "$target_ip" "$rc"
      printf '%s\n' "$clean_ping_out"
    } | append_locked "$RAW_LOG"

    mac="$(ip neigh show "$target_ip" dev "$IFACE" 2>/dev/null | awk '/lladdr/ {print toupper($5); exit}')"
    safe_mac="$(sanitize_field "$mac")"
    safe_target="$(sanitize_field "$target_ip")"

    if [ "$rc" -eq 0 ]; then
      latency="$(extract_latency_seconds "$clean_ping_out" || true)"
      safe_latency="$(sanitize_field "$latency")"
      printf '%s,%s,SUCCESS,%s,%s,%s,UP,%s\n' "$safe_ts" "$run_id" "$safe_src" "$safe_target" "$safe_mac" "$safe_latency" | append_locked "$OUT_CSV"
    elif [ "$rc" -eq 1 ]; then
      printf '%s,%s,SUCCESS,%s,%s,%s,DOWN,\n' "$safe_ts" "$run_id" "$safe_src" "$safe_target" "$safe_mac" | append_locked "$OUT_CSV"
    else
      printf '%s,%s,FAIL,%s,%s,%s,UNKNOWN,\n' "$safe_ts" "$run_id" "$safe_src" "$safe_target" "$safe_mac" | append_locked "$OUT_CSV"
    fi
  done

  [ "$invalid_found" -eq 1 ] && echo "INFO [RunID=${run_id}]: Completed scan with ${#valid_targets[@]} valid target(s)." >&2

  elapsed=$(( $(date +%s) - start_epoch ))
  sleep_for=$(( INTERVAL - elapsed ))
  [ "$sleep_for" -lt 1 ] && sleep_for=1
  sleep "$sleep_for"
done
```

Press `Ctrl+O`, `Enter`, then `Ctrl+X` to exit `nano`.

  

4. Validate syntax and set permissions:
    

Bash

```shell
bash -n /var/log/ip_scanner/ping_monitor.sh
sudo chmod 755 /var/log/ip_scanner/ping_monitor.sh
```

# Running & Managing the Script

Run in background:

  

Bash

```shell
sudo nohup /var/log/ip_scanner/ping_monitor.sh >/var/log/ip_scanner/output/ping_monitor_err.log 2>&1 &
```

Stop:

  

Bash

```shell
sudo pkill -f "/var/log/ip_scanner/ping_monitor.sh" || true
```

Restart after modification (with timestamped archive):

  

Bash

```shell
stamp="$(date +%Y%m%d_%H%M%S)"

sudo pkill -f "/var/log/ip_scanner/ping_monitor.sh" || true

[ -f /var/log/ip_scanner/output/ping_targets.csv ] && sudo mv /var/log/ip_scanner/output/ping_targets.csv "/var/log/ip_scanner/output/ping_targets_${stamp}.csv"
[ -f /var/log/ip_scanner/output/ping_monitor_raw.log ] && sudo mv /var/log/ip_scanner/output/ping_monitor_raw.log "/var/log/ip_scanner/output/ping_monitor_raw_${stamp}.log"
[ -f /var/log/ip_scanner/output/ping_monitor_err.log ] && sudo mv /var/log/ip_scanner/output/ping_monitor_err.log "/var/log/ip_scanner/output/ping_monitor_err_${stamp}.log"

bash -n /var/log/ip_scanner/ping_monitor.sh
sudo nohup /var/log/ip_scanner/ping_monitor.sh >/var/log/ip_scanner/output/ping_monitor_err.log 2>&1 &
```

Check if logs are populating:

  

Bash

```shell
cat /var/log/ip_scanner/output/ping_monitor_err.log
tail -n 10 /var/log/ip_scanner/output/ping_targets.csv
```

Remove targets and scanner directory:

  

Bash

```shell
sudo pkill -f "/var/log/ip_scanner/ping_monitor.sh" || true
sudo rm -rf /var/log/ip_scanner
```

# Output Examples

`ping_monitor_raw.log`

  

Plaintext

```
=== 2026-12-08T11:37:20+0800 | RunID=3 | iface=eth1 | targets=2 ===
--- 192.168.1.2 (rc=0) ---
PING 192.168.1.2 (192.168.1.2) from 192.168.1.3 eth1: 56(84) bytes of data.
64 bytes from 192.168.1.2: icmp_seq=1 ttl=64 time=0.330 ms

--- 192.168.1.2 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 0.330/0.330/0.330/0.000 ms
--- 192.168.1.35 (rc=0) ---
PING 192.168.1.35 (192.168.1.35) from 192.168.1.3 eth1: 56(84) bytes of data.
64 bytes from 192.168.1.35: icmp_seq=1 ttl=64 time=1.000 ms

--- 192.168.1.35 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 1.000/1.000/1.000/0.000 ms
```

`ping_targets.csv`

  

Plaintext

```
Timestamp,RunID,PingResult,SourceIP,TargetIP,TargetMACAddress,HostState,LatencySeconds
2026-12-08T11:02:25+0800,1,SUCCESS,192.168.1.3,192.168.1.2,38:FF:59:00:8F:F5,UP,0.000330
2026-12-08T11:02:25+0800,1,SUCCESS,192.168.1.3,192.168.1.35,00:1B:C2:F5:5B:59,UP,0.001000
```

`ping_monitor_err.log`

Plaintext

```
nohup: ignoring input
[2026-12-08T11:48:10+0800] ERROR [RunID=24]: '/var/log/ip_scanner/input/target_hosts.txt' has 0 valid IP addresses; skipping scan for this cycle.
```

## Output Examples
namp_monitor_raw.log
```
=== 2026-12-08T11:37:20+0800 | RunID=3 | rc=0 ===
WARNING: If -S is being used to fake your source address, you may also have to use -e <interface> and -Pn .  If you are using it to specify your real source address, you can ignore this warning.
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-08 11:37 HKT
Nmap scan report for 192.168.1.2
Host is up (0.00033s latency).
MAC Address: 38:FF:59:00:8F:F5 (Unknown)
Nmap scan report for 192.168.1.35
Host is up (0.0010s latency).
MAC Address: 00:1B:C2:F5:5B:59 (Integrated Control Technology Limitied)
Nmap done: 2 IP addresses (2 hosts up) scanned in 13.03 seconds
=== 2026-12-08T11:45:13+0800 | RunID=4 | rc=0 ===
WARNING: If -S is being used to fake your source address, you may also have to use -e <interface> and -Pn .  If you are using it to specify your real source address, you can ignore this warning.
Starting Nmap 7.80 ( https://nmap.org ) at 2026-12-08 11:45 HKT
Nmap scan report for 192.168.1.2
Host is up (0.00086s latency).
MAC Address: 38:FF:59:00:8F:F5 (Unknown)
Nmap scan report for 192.168.1.35
Host is up (0.0015s latency).
MAC Address: 00:1B:C2:F5:5B:59 (Integrated Control Technology Limitied)
Nmap done: 2 IP addresses (2 hosts up) scanned in 13.03 seconds
```

nmap_targets.csv
```
Timestamp,RunID,NmapResult,SourceIP,TargetIP,TargetMACAddress,HostState,LatencySeconds
2026-12-08T11:02:25+0800,1,SUCCESS,192.168.1.3,192.168.1.2,38:FF:59:00:8F:F5,UP,0.00025
2026-12-08T11:02:25+0800,1,SUCCESS,192.168.1.3,192.168.1.35,00:1B:C2:F5:5B:59,UP,0.0012
2026-12-08T11:03:25+0800,2,SUCCESS,192.168.1.3,192.168.1.2,38:FF:59:00:8F:F5,UP,0.00020
2026-12-08T11:03:25+0800,2,SUCCESS,192.168.1.3,192.168.1.35,00:1B:C2:F5:5B:59,UP,0.0012
2026-12-08T11:04:25+0800,3,SUCCESS,192.168.1.3,192.168.1.2,38:FF:59:00:8F:F5,UP,0.00018
2026-12-08T11:04:25+0800,3,SUCCESS,192.168.1.3,192.168.1.35,00:1B:C2:F5:5B:59,UP,0.0014
2026-12-08T11:05:25+0800,4,SUCCESS,192.168.1.3,192.168.1.2,38:FF:59:00:8F:F5,UP,0.00014
2026-12-08T11:05:25+0800,4,SUCCESS,192.168.1.3,192.168.1.35,00:1B:C2:F5:5B:59,UP,0.0011
2026-12-08T11:06:25+0800,5,SUCCESS,192.168.1.3,192.168.1.2,38:FF:59:00:8F:F5,UP,0.00013
2026-12-08T11:06:25+0800,5,SUCCESS,192.168.1.3,192.168.1.35,00:1B:C2:F5:5B:59,UP,0.0011
```

nmap_monitor_err.log
```
nohup: ignoring input
[2026-12-08T11:48:10+0800] ERROR [RunID=24]: '/root/target_hosts.txt' has 0 valid IP addresses; skipping scan for this cycle.
```

# List of IP addresses to scan, grouped by source IP
### `138.10.184.11` (USC — Tests 1–52)

```bash
printf '%s\n' 10.247.37.13 10.247.37.15 10.247.37.19 128.49.14.22 10.252.198.197 10.252.198.151 10.252.198.199 10.252.80.51 10.252.80.52 10.252.80.53 10.252.80.54 10.252.172.103 10.252.197.151 10.252.197.152 128.49.14.167 128.49.14.146 128.49.14.149 128.49.14.29 10.252.20.30 10.252.20.31 10.252.20.40 10.252.20.100 10.252.20.101 10.252.20.104 10.252.20.105 10.252.20.106 10.252.20.107 10.252.20.108 10.252.20.109 10.252.20.110 10.252.20.111 10.252.20.112 10.252.20.113 10.252.20.114 10.252.20.115 10.252.20.116 10.252.20.117 10.252.20.118 10.252.20.119 10.252.20.120 10.252.20.121 10.252.20.122 10.252.20.132 10.252.20.133 10.252.20.134 10.252.20.135 172.21.208.141 | sudo tee -a /var/log/ip_scanner/input/target_hosts.txt >/dev/null
```

### `138.10.184.12` (USC RT / AFC Workstation — Test 53)

```bash
printf '%s\n' 172.21.208.141 | sudo tee -a /var/log/ip_scanner/input/target_hosts.txt >/dev/null
```

### Gate EMMs (`138.10.184.21`, `138.10.184.23`, `138.10.184.40`, `138.10.184.42` — Tests 54–55, 59–62, 67–68, 71–80)

```bash
printf '%s\n' 128.166.250.76 128.166.115.76 128.166.250.73 128.166.115.73 128.166.250.75 128.166.115.75 128.164.250.25 128.164.115.32 128.164.250.26 128.164.250.27 128.166.115.23 172.21.250.121 172.21.218.141 172.21.208.141 128.59.255.20 | sudo tee -a /var/log/ip_scanner/input/target_hosts.txt >/dev/null
```

Fix the `/0` prefix length on Ubuntu `eth1`
```bash
ip addr flush dev eth1
ip addr add 138.188.208.3/24 dev eth1
ip link set eth1 up
```