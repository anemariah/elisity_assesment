#!/usr/bin/env python3

import re, json, sys
from datetime import datetime, timedelta
from collections import defaultdict, deque
from pathlib import Path

# --- settings ---
SENSITIVE = ['/etc/passwd','/var/log/auth.log','/root/.bashrc','/admin/panel']
WINDOW = timedelta(seconds=120)
THRESHOLD = 3

# --- get logfile ---
if len(sys.argv)<2:
    print("usage: python3 security_analyzer.py logfile.txt"); sys.exit(1)
f = Path(sys.argv[1])
if not f.exists(): print("file not found"); sys.exit(1)

lines = f.read_text(encoding="utf-8").splitlines()
pattern = re.compile(r'^\[(.*?)\]\s+\S+\s+(\S+)\s+(\S+)\s+(.*)$')

incidents = []
ports = defaultdict(lambda: defaultdict(deque))

# --- analyze all in one loop ---
for l in lines:
    m = pattern.match(l)
    if not m: continue
    t = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
    ip, ev, msg = m.group(2), m.group(3), m.group(4)

    # Unusual Access
    if ev=="UNUSUAL_ACCESS" or any(p in msg for p in SENSITIVE):
        incidents.append({"time":t.isoformat(),"ip":ip,"rule":"Unusual Access",
                          "details":[p for p in SENSITIVE if p in msg] or msg})

    # Port Scan Detection
    port_match = re.search(r'target=(\d+)', msg)
    if ev=="PORT_SCAN_ATTEMPT" and port_match:
        p = int(port_match.group(1))
        ports[ip][p].append(t)
        for pp in list(ports[ip]):
            while ports[ip][pp] and ports[ip][pp][0]<t-WINDOW: ports[ip][pp].popleft()
            if not ports[ip][pp]: del ports[ip][pp]
        if len(ports[ip])>=THRESHOLD:
            incidents.append({"time":t.isoformat(),"ip":ip,"rule":"Port Scan",
                              "details":sorted(list(ports[ip].keys()))})

# --- simple report ---
print("=== Security Report ===\nTotal lines:",len(lines),"\nIncidents:",len(incidents))
for i,x in enumerate(incidents,1):
    print(f"{i}. [{x['time']}] {x['rule']} from {x['ip']}\n   {x['details']}")

json.dump(incidents, open("report.json","w"), indent=2)
print("\nReport saved as report.json")


