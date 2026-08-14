TLS Scanner
===========

Finds services on a network segment that still accept TLS 1.0 or 1.1,
checks certificate expiry, and flags weak signature algorithms.

Runs on Linux and Windows — same program, built from src/.

  tls-scanner        Linux (static — runs on any Linux, nothing to install)
  tls-scanner.exe    Windows
  config/scanner.json  what to scan
  start.sh / start.bat  launch the dashboard
  build.sh / build.bat  rebuild from src/
  selftest.sh        prove it works with no network (Linux)
  src/               full source code
  results/           created on first scan


Nothing to install
------------------
The scanner is a single self-contained program. Go is NOT required on
the machine that runs it — the binary has no runtime, no libraries and
no dependencies. Copy the folder and run it.

  tls-scanner        Linux (static: runs on any Linux, old glibc included)
  tls-scanner.exe    Windows

Go is only needed to rebuild from src/ via build.sh / build.bat.


Start it
--------
Linux:    ./start.sh
Windows:  double-click start.bat

Both open the dashboard at http://127.0.0.1:8087.


Choosing what to scan
---------------------
Go to the Segments tab and tick the segments you want (all enabled ones
are ticked by default). Then press "Run scan" at the top — it scans
whatever is ticked, showing live progress in a panel. If nothing is
ticked it sends you to the Segments tab to pick at least one, rather
than scanning everything by accident. Disabled segments can't be
ticked.


Ports
-----
Set the ports once in the "defaults" block of config/scanner.json and
every segment inherits them:

  "defaults": {
    "ports": [443, 8443, 636, 993, 995, 465, 587, 25, 110, 143, 5432],
    "probe_ports": [22, 443, 8443],
    ...
  }

A segment only needs its own "ports" line if it should scan something
different (e.g. a MySQL-only VLAN: "ports": [3306]). A segment's own
ports override the defaults.

ports vs probe_ports: probe_ports is a fast sweep to find which hosts
are alive; ports is the full TLS test run on those live hosts. A host
that answers on any probe port then gets scanned on the whole ports
list. Keep probe_ports short but make sure every host answers on at
least one of them — on a segment where hosts only expose one unusual
port, add that port to probe_ports too, or they won't be detected.


The CSV export
--------------
Every scan writes two CSVs into results/<segment>/:

  SCAN-<timestamp>.csv   snapshot of that scan — the audit record.
  current.csv            the live worklist, what is open right now.

Each row has status (new / persisting / fixed) and days_open, so the
CSV shows what changed on its own. The remediation_action column says
"disable-legacy-safe" or "enable-modern-first" — sort by it to see
which fixes are safe now and which would take a service offline.

In the dashboard, open a segment and click "Download CSV".


Reading a finding
-----------------
Four cells — TLS 1.0 / 1.1 / 1.2 / 1.3 — filled where accepted, red
where obsolete:

  [#][#][#][ ]   old and modern -> safe to turn off the old
  [#][ ][ ][ ]   old only       -> turning it off takes the service down


MS17-010 (EternalBlue) verdicts
-------------------------------
For a host with SMBv1 enabled, the scanner asks Nmap's smb-vuln-ms17-010
script whether it is actually EternalBlue-vulnerable. It reports one of:

  VULNERABLE   confirmed exploitable — patch KB4012212 and disable SMBv1.
  patched      confirmed not exploitable — SMBv1 should still be off.
  hardened     the host refused both an anonymous AND a guest SMB session,
               so the patch check could not run. SMBv1 is still confirmed
               on (a real finding), but the patch state cannot be read from
               the network without credentials. This is common on a
               well-hardened host and is a GOOD sign — the host is
               turning away unauthenticated inspection.

On a "hardened" verdict the finding keeps its OS-based severity (a legacy
Windows host stays critical) rather than being downgraded — we never call
a host safe just because it declined to answer. To turn "hardened" into a
definitive patched/unpatched, use a credentialed check or cross-reference
the endpoint team's WSUS/SCCM patch export by hostname; neither needs this
scanner to hold live credentials.

The guest attempt uses username "guest" with no password — no real
account, no privilege. It only runs as a fallback after an anonymous
session is refused, so on a hardened segment expect the SMB check to make
up to two Nmap calls per SMBv1 host. If that is too much scan traffic for
the SOC's IPS, lower the confirm timeout or coordinate a scan window.


Rebuilding from source
----------------------
  Linux:    ./build.sh      (needs Go 1.22+)
  Windows:  build.bat


Exit codes (command line)
-------------------------
  0  nothing new
  1  new high or critical findings
  2  a scan failed or the config is invalid
