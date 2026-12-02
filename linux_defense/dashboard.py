import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Event
from typing import Type

from .events import emit, recent_events


_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>Linux Defense Monitor</title>
  <style>
    :root { font: 16px/1.5 system-ui, sans-serif; color-scheme: light dark; }
    body { max-width: 1050px; margin: 2rem auto; padding: 0 1rem; }
    header { display: flex; align-items: baseline; justify-content: space-between; gap: 1rem; }
    h1 { margin-bottom: .25rem; }
    .muted { opacity: .7; }
    .status { color: #248a52; font-weight: 600; }
    .panel { border: 1px solid #8886; border-radius: 10px; overflow: hidden; }
    table { border-collapse: collapse; width: 100%; }
    th, td { padding: .7rem; text-align: left; vertical-align: top; border-bottom: 1px solid #8884; }
    th { background: #8882; }
    td:first-child { white-space: nowrap; }
    .risk { font-weight: 700; white-space: nowrap; }
    .critical { color: #d33; }
    .high { color: #d70; }
    .medium { color: #a80; }
    .low, .info { opacity: .7; }
    .details { overflow-wrap: anywhere; }
    .empty { padding: 2rem; text-align: center; }
    @media (max-width: 650px) {
      body { margin-top: 1rem; }
      th:first-child, td:first-child { display: none; }
      th, td { padding: .55rem; }
    }
  </style>
</head>
<body>
  <header>
    <div><h1>Linux Defense</h1><div class="muted">Local, read-only monitoring dashboard</div></div>
    <div id="status" class="status">Connecting...</div>
  </header>
  <p class="muted">Recent events are loaded from the local database. This page does not block or modify anything.</p>
  <section class="panel">
    <table>
      <thead><tr><th>Time</th><th>Risk</th><th>Event</th><th>Details</th></tr></thead>
      <tbody id="events"><tr><td colspan="4" class="empty">Loading events…</td></tr></tbody>
    </table>
  </section>
  <script>
    const body = document.getElementById("events");
    const status = document.getElementById("status");
    function cell(row, value) {
      const element = document.createElement("td");
      element.textContent = value;
      row.appendChild(element);
    }
    async function refresh() {
      try {
        const response = await fetch("/api/events", {cache: "no-store"});
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const events = await response.json();
        const rows = document.createDocumentFragment();
        for (const item of events) {
          const row = document.createElement("tr");
          cell(row, new Date(item.timestamp).toLocaleString());
          const risk = document.createElement("td");
          const severity = ["critical", "high", "medium", "low", "info"].includes(item.severity)
            ? item.severity
            : "info";
          risk.className = `risk ${severity}`;
          risk.textContent = `${severity.toUpperCase()} (${item.risk_score ?? 0}/100)`;
          row.appendChild(risk);
          cell(row, item.event || "event");
          const details = {...item};
          delete details.timestamp;
          delete details.event;
          delete details.severity;
          delete details.risk_score;
          const detailCell = document.createElement("td");
          detailCell.className = "details";
          detailCell.textContent = JSON.stringify(details);
          row.appendChild(detailCell);
          rows.appendChild(row);
        }
        body.replaceChildren(rows);
        if (events.length === 0) {
          const row = document.createElement("tr");
          const empty = document.createElement("td");
          empty.colSpan = 4;
          empty.className = "empty";
          empty.textContent = "No events yet.";
          row.appendChild(empty);
          body.appendChild(row);
        }
        status.textContent = `Connected | ${events.length} recent events`;
      } catch (error) {
        status.textContent = `Dashboard refresh failed: ${error.message}`;
      }
    }
    refresh();
    setInterval(refresh, 2000);
  </script>
</body>
</html>
"""


def _handler() -> Type[BaseHTTPRequestHandler]:
    class DashboardHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/":
                content = _PAGE.encode("utf-8")
                content_type = "text/html; charset=utf-8"
            elif self.path == "/api/events":
                content = json.dumps(recent_events(), default=str).encode("utf-8")
                content_type = "application/json; charset=utf-8"
            else:
                self.send_error(404)
                return

            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, _format: str, *_args: object) -> None:
            return

    return DashboardHandler


def serve_dashboard(stop: Event, port: int = 8765) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", port), _handler())
    server.timeout = 0.5
    emit("dashboard_started", url=f"http://127.0.0.1:{port}")
    try:
        while not stop.is_set():
            server.handle_request()
    finally:
        server.server_close()
