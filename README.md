# Linux Defense

A Linux monitoring and scanning starter for file integrity changes,
suspicious process/socket activity, and optional passive network observation.
It does not block addresses or terminate processes.
Quarantining scanner detections is available only when explicitly configured
with `--quarantine-dir`; otherwise detections are alert-only.

## Install

Use Python 3.10 or later:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
```

Run the unit tests with `python -m unittest discover -s tests -v`.

## Run

```bash
linux-defense
```

Open **http://127.0.0.1:8765** in your browser to see recent monitoring events.
The dashboard refreshes automatically and shows the latest 500 stored events.
It is read-only and binds only to localhost; it has no login, so do not change
the bind address or expose it to a network.

### Run with elevated privileges

For a local test where the current user cannot read selected monitored files,
run the installed virtual-environment entry point with `sudo`:

```bash
sudo .venv/bin/linux-defense
```

This runs **the entire daemon** as root, including its dashboard and database
writer. The dashboard still binds only to `127.0.0.1`. Stop it with Ctrl+C.
The default event database will normally be under root's state directory
(`/root/.local/state/linux-defense/events.sqlite3`); pass `--database` to
choose another trusted local path.
Only do this with source code and dependencies you trust: a root process
executes the code in this checkout, so do not run it this way if untrusted
users can modify the project or virtual environment. For ongoing monitoring,
prefer a dedicated service account and grant only the read permissions needed
for the selected logs and paths. Do not expose the dashboard to a network.

By default, events are stored locally in
`~/.local/state/linux-defense/events.sqlite3` (or under `$XDG_STATE_HOME`).
The database file is restricted to the current user and pruned to about the
most recent 100,000 events. Use `--database /path/to/events.sqlite3` to choose
a different location. Events include local paths, IP addresses, and process
metadata, so keep the database on a trusted local filesystem.

The daemon snapshots `/etc/ssh` and `/etc/sudoers.d` for file changes, and
checks established external TCP connections owned by shell or script
processes. Repeat `--watch` to choose monitored files/directories:

```bash
linux-defense --watch /etc/ssh --watch /opt/my-app
```

Built-in local detection rules label events with a severity and a 0–100 risk
score. These rules only classify and record events; they do not contact
third-party services or take response actions.

For an opt-in process-spawn rule, pass an exact `PARENT:CHILD` pair:

```bash
linux-defense --spawn-rule python3:sleep
```

This observes only; it does not start or stop processes. To demonstrate with a
real but harmless child process, run this in another terminal while the
monitor is running:

```bash
python3 -c 'import subprocess; subprocess.run(["sleep", "30"], check=True)'
```

The monitor should report `suspicious_process_spawn` with the matching rule.
Process detection polls once per second, so leave the child running long enough
to be observed. Only use process rules on systems you administer.

## File scanning

Pass `--scan` once per file or directory to enable scanning and real-time
monitoring of those paths. The watcher uses Linux filesystem events; this is
user-space monitoring, not a pre-execution block, so a file may be opened or
run before a scan completes.

When `clamscan` is installed, Linux Defense uses ClamAV signatures. On Pop!_OS,
install ClamAV with:

```bash
sudo apt update
sudo apt install clamav clamav-freshclam
clamscan --version
```

Keep the ClamAV signature database updated using the package's
`clamav-freshclam` service. If ClamAV is unavailable, the built-in fallback
detects the EICAR test string only; other files are reported as **unscanned**,
not clean. The scanner skips symbolic links and special files. Keep scan roots
focused and do not point it at `/`, `/proc`, `/sys`, `/dev`, or `/run`.

Scanning is opt-in. For example:

```bash
linux-defense --scan "$HOME/Downloads"
```

To also quarantine detections, specify a restricted directory outside the
scan roots. The directory must be owned by the daemon user, accessible only to
that user, and on the same filesystem as scanned files:

```bash
install -d -m 700 "$HOME/.local/state/linux-defense/quarantine"
linux-defense \
  --scan "$HOME/Downloads" \
  --quarantine-dir "$HOME/.local/state/linux-defense/quarantine"
```

Quarantine moves the detected file and writes metadata; it does not stop a
process that is already running. Review a detection before restoring. Restore
requires an explicit interactive confirmation and refuses to overwrite an
existing destination:

```bash
linux-defense-restore /path/to/ID.quarantine
```

If running the daemon with `sudo`, use a quarantine directory owned by root
and run the restore command with `sudo` as well. Without `--quarantine-dir`,
detected files are reported but not moved.

## Presentation and live demo

### Short pitch

> Linux Defense is a local Linux monitoring prototype. It watches
> selected files, checks process/socket activity, and
> can optionally scan selected files with ClamAV and observe network packets.
> It turns those signals into severity- and risk-scored events in a local
> dashboard. Quarantine is opt-in; it does not block traffic, terminate
> processes, or send data to third parties.

Be clear that this is a starter, not a replacement for a mature endpoint
detection product. Process-spawn alerts require an explicitly configured
parent-child rule; packet monitoring is optional; visibility depends on the
permissions and sources configured.

### Safe local demonstration

Use directories you own. This demo makes actual filesystem changes and starts
a harmless child process; it does not make network connections or require
`sudo`. It avoids scanning or quarantining your existing Downloads or system
files.

In terminal 1, prepare real directories and start monitoring them:

```bash
DEMO_DIR="$HOME/linux-defense-live-demo"
mkdir -p "$DEMO_DIR/watch" "$DEMO_DIR/scan"
printf 'original contents\n' > "$DEMO_DIR/watch/baseline.txt"
PARENT="$(.venv/bin/python -c 'import psutil; print(psutil.Process().name())')"
.venv/bin/linux-defense \
  --watch "$DEMO_DIR/watch" \
  --scan "$DEMO_DIR/scan" \
  --database "$DEMO_DIR/events.sqlite3" \
  --spawn-rule "$PARENT:sleep"
```

Open **http://127.0.0.1:8765**. In terminal 2 (also from the project root),
run these individual commands to create events:

```bash
DEMO_DIR="$HOME/linux-defense-live-demo"
PARENT="$(.venv/bin/python -c 'import psutil; print(psutil.Process().name())')"
# Modify an existing watched file: expect file_modified within about 30 seconds.
printf 'changed at %s\n' "$(date -Is)" >> "$DEMO_DIR/watch/baseline.txt"

# Add a file and leave it there until file_added appears (up to 30 seconds).
printf 'manual demo file\n' > "$DEMO_DIR/watch/new.txt"

# Create the harmless EICAR test pattern to trigger malware_detected.
.venv/bin/python -c 'from pathlib import Path; import sys; Path(sys.argv[1]).write_bytes(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")' \
  "$DEMO_DIR/scan/eicar-test-file.txt"

# Spawn a real, harmless child process; expect suspicious_process_spawn.
.venv/bin/python -c 'import subprocess; subprocess.run(["sleep", "30"], check=True)'
```

After `file_added` appears, remove the file to demonstrate `file_removed`:

```bash
rm "$DEMO_DIR/watch/new.txt"
```

The scanner uses filesystem notifications, while the file-integrity monitor
checks every 30 seconds. Leave the added file in place until its event appears
before removing it; otherwise a fast add/remove can occur between integrity
polls. Process-spawn detection polls once per second. Without ClamAV, only the
EICAR test pattern is detected; other files are marked unscanned.

Quarantine is off in this example. To demonstrate it on this test directory,
create a private quarantine directory before starting the monitor and add its
option to the command:

```bash
mkdir -m 700 "$DEMO_DIR/quarantine"
.venv/bin/linux-defense \
  --watch "$DEMO_DIR/watch" \
  --scan "$DEMO_DIR/scan" \
  --database "$DEMO_DIR/events.sqlite3" \
  --spawn-rule "$PARENT:sleep" \
  --quarantine-dir "$DEMO_DIR/quarantine"
```

Stop the first monitor before running this second command on the same dashboard
port.
The EICAR test file is harmless but will be moved out of the scan directory.
Do not enable quarantine when scanning real personal files unless you intend
for detected files to be moved. Stop the monitor with Ctrl+C.

For an optional network-observation segment, identify an interface with
`ip -br link` and start the monitor with `--interface <interface>` (for example
`--interface eth0`). This is passive packet observation; alerts require
matching traffic to be present, and the monitor does not generate traffic.
Only observe an authorized lab network.

If port 8765 is already in use, choose another local port with
`--dashboard-port`, for example `linux-defense --dashboard-port 8766`.

The file-integrity baseline is created at startup, so changes made before the
daemon starts are not detected. Keep monitored roots focused: scanning large
trees can be expensive. Log access and process/socket visibility depend on the
user running the service; permission errors are emitted as events rather than
silently ignored.

Optional passive packet observation uses Scapy:

```bash
sudo .venv/bin/linux-defense --interface eth0
```

This requires packet-capture privileges and may require libpcap/Npcap support
for Scapy's capture filter. It reports possible SYN port scans and changes in
observed ARP mappings; it does not transmit packets or modify firewall rules.
Only monitor systems and networks you are authorized to administer. Without
`--interface`, packet monitoring is disabled.

Events are emitted as JSON lines to standard output, making them suitable for
`systemd`/journald. For a service, run under a dedicated account with only the
read access needed for the selected logs and monitored paths. Grant
`CAP_NET_RAW` only when packet monitoring is enabled. Do not grant
`CAP_NET_ADMIN`: this starter has no firewall-control code.
