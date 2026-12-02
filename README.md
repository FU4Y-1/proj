# Linux Defense

An alert-only Linux monitoring starter for authentication failures, file
integrity changes, suspicious process/socket activity, and optional passive
network observation. It **does not** block addresses, kill processes, or
quarantine files. Review each alert and take action through your normal,
authorized administration process.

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

By default, events are stored locally in
`~/.local/state/linux-defense/events.sqlite3` (or under `$XDG_STATE_HOME`).
The database file is restricted to the current user and pruned to about the
most recent 100,000 events. Use `--database /path/to/events.sqlite3` to choose
a different location. Events include local paths, IP addresses, and process
metadata, so keep the database on a trusted local filesystem.

The daemon reads new failed SSH/PAM authentication events from
`/var/log/auth.log` when that file exists, and automatically falls back to
`journalctl` when it does not. It also snapshots `/etc/ssh` and
`/etc/sudoers.d` for file changes, and checks established external TCP
connections owned by shell or script processes. If journal access is denied,
run with suitable read permissions or use `--auth-source file` with an
accessible log. Choose the source explicitly with `--auth-source auto|file|journal`.
Use `--auth-log` for a different log file and repeat `--watch` to choose
monitored files/directories:

```bash
linux-defense --auth-source file --auth-log /var/log/secure --watch /etc/ssh --watch /opt/my-app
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
