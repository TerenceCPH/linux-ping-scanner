## Prerequisites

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
---

# Commands
To configure `ping_monitor.sh`, only change the values in `IFACE`, `SRC_IP`, `INTERVAL`, `START_TIME`, `END_TIME`. Do NOT modify any functions inside the script.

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
To check if logs are populating in the output folder,
```bash
cat /var/log/ip_scanner/output/ping_monitor_err.log
tail -n 10 /var/log/ip_scanner/output/ping_targets.csv
```