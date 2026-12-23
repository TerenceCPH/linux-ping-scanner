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
```bash
sudo mkdir -p /var/log/ip_scanner/input /var/log/ip_scanner/output
```

2. Create `/var/log/ip_scanner/input/target_hosts.txt` with one IPv4 address per line (comments starting with `#` and blank lines are ignored; duplicates are deduplicated at runtime):
```bash
sudo nano /var/log/ip_scanner/input/target_hosts.txt
```

# Running & Managing the Script

If `ping_monitor.sh` is copied from external source into Linux (through Filezilla), run the following command first.
```bash
tr -d '\\r' < ping_monitor.sh > ping_monitor.sh.tmp \&\& mv ping_monitor.sh.tmp ping_monitor.sh \&\& chmod +x ping_monitor.sh
```

To start `ping_monitor.sh`,
```bash
sudo nohup /var/log/ip_scanner/ping_monitor.sh >/var/log/ip_scanner/output/ping_monitor_err.log 2>\&1 \&
```
To stop `ping_monitor.sh`,
```bash
sudo pkill -f "/var/log/ip_scanner/ping_monitor.sh" || true
```

Restart after modification (with timestamped archive):
```bash
stamp="$(date +%Y%m%d_%H%M%S)"

sudo pkill -f "/var/log/ip_scanner/ping_monitor.sh" || true

[ -f /var/log/ip_scanner/output/ping_targets.csv ] && sudo mv /var/log/ip_scanner/output/ping_targets.csv "/var/log/ip_scanner/output/ping_targets_${stamp}.csv"
[ -f /var/log/ip_scanner/output/ping_monitor_raw.log ] && sudo mv /var/log/ip_scanner/output/ping_monitor_raw.log "/var/log/ip_scanner/output/ping_monitor_raw_${stamp}.log"
[ -f /var/log/ip_scanner/output/ping_monitor_err.log ] && sudo mv /var/log/ip_scanner/output/ping_monitor_err.log "/var/log/ip_scanner/output/ping_monitor_err_${stamp}.log"

bash -n /var/log/ip_scanner/ping_monitor.sh
sudo nohup /var/log/ip_scanner/ping_monitor.sh >/var/log/ip_scanner/output/ping_monitor_err.log 2>&1 &
```

To check if logs are populating in the output folder,
```bash
cat /var/log/ip_scanner/output/ping_monitor_err.log
tail -n 10 /var/log/ip_scanner/output/ping_targets.csv
```

Remove targets and scanner directory:
```bash
sudo pkill -f "/var/log/ip_scanner/ping_monitor.sh" || true
sudo rm -rf /var/log/ip_scanner
```

# Output Examples

`ping_monitor_raw.log`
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
```
Timestamp,RunID,PingResult,SourceIP,TargetIP,TargetMACAddress,HostState,LatencySeconds
2026-12-08T11:02:25+0800,1,SUCCESS,192.168.1.3,192.168.1.2,XX:XX:XX:XX:XX:XX,UP,0.000330
2026-12-08T11:02:25+0800,1,SUCCESS,192.168.1.3,192.168.1.35,XX:XX:XX:XX:XX:XX,UP,0.001000
```

`ping_monitor_err.log`
```
nohup: ignoring input
[2026-12-08T11:48:10+0800] ERROR [RunID=24]: '/var/log/ip_scanner/input/target_hosts.txt' has 0 valid IP addresses; skipping scan for this cycle.
```
