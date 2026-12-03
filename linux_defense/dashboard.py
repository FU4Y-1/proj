import json
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event
from typing import Type
from urllib.parse import parse_qs, urlsplit

from .events import emit, recent_events, recent_scan_results, recommend
from .scanner import scan_file


_MAX_UPLOAD_BYTES = 25 * 1024 * 1024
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
    form { display: flex; flex-wrap: wrap; align-items: center; gap: .75rem; margin-bottom: 1rem; }
    button { padding: .5rem .85rem; }
    #upload-status { min-height: 1.5em; }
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
    .scan-clean { color: #248a52; font-weight: 600; }
    .scan-detected, .scan-error { color: #d33; font-weight: 600; }
    .scan-unscanned { opacity: .7; }
    #scans td { overflow-wrap: anywhere; }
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
    <div><h1>Linux Defense</h1><div class="muted">Local file scanner and monitoring dashboard</div></div>
    <div id="status" class="status">Connecting...</div>
  </header>
  <p class="muted">Risk scores are fixed rule-based triage values, not probabilities. This page does not block anything.</p>
  <h2>Scan files</h2>
  <p class="muted">Choose up to 10 files (25 MiB each). Uploads are scanned locally and discarded after scanning; they are not saved or quarantined.</p>
  <form id="upload-form">
    <input id="upload-files" type="file" multiple required>
    <button id="upload-button" type="submit">Scan selected files</button>
    <span id="upload-status" class="muted" aria-live="polite"></span>
  </form>
  <h2>File scan results</h2>
  <p class="muted">Results for uploaded files and files under paths configured with <code>--scan</code>.</p>
  <section class="panel">
    <table>
      <thead><tr><th>Time</th><th>Status</th><th>File</th><th>Engine</th><th>Detection / error</th><th>SHA-256</th></tr></thead>
      <tbody id="scans"><tr><td colspan="6" class="empty">Waiting for scan results…</td></tr></tbody>
    </table>
  </section>
  <h2>Recent events</h2>
  <p class="muted">Events and risk scores are loaded from the local database.</p>
  <section class="panel">
    <table>
      <thead><tr><th>Time</th><th>Rule score</th><th>Event</th><th>Details</th></tr></thead>
      <tbody id="events"><tr><td colspan="4" class="empty">Loading events…</td></tr></tbody>
    </table>
  </section>
  <script>
    const body = document.getElementById("events");
    const scansBody = document.getElementById("scans");
    const status = document.getElementById("status");
    const uploadForm = document.getElementById("upload-form");
    const uploadFiles = document.getElementById("upload-files");
    const uploadButton = document.getElementById("upload-button");
    const uploadStatus = document.getElementById("upload-status");
    const maxUploadBytes = 25 * 1024 * 1024;
    function cell(row, value) {
      const element = document.createElement("td");
      element.textContent = value;
      row.appendChild(element);
    }
    async function refresh() {
      try {
        const [eventsResponse, scansResponse] = await Promise.all([
          fetch("/api/events", {cache: "no-store"}),
          fetch("/api/scans", {cache: "no-store"})
        ]);
        if (!eventsResponse.ok) throw new Error(`Events HTTP ${eventsResponse.status}`);
        if (!scansResponse.ok) throw new Error(`Scans HTTP ${scansResponse.status}`);
        const events = await eventsResponse.json();
        const scans = await scansResponse.json();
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

        const scanRows = document.createDocumentFragment();
        for (const scan of scans) {
          const row = document.createElement("tr");
          cell(row, new Date(scan.timestamp).toLocaleString());
          const result = document.createElement("td");
          const scanStatus = ["clean", "detected", "unscanned", "error"].includes(scan.status)
            ? scan.status
            : "error";
          result.className = `scan-${scanStatus}`;
          result.textContent = scanStatus.toUpperCase();
          row.appendChild(result);
          cell(row, scan.path || "");
          cell(row, scan.engine || "");
          cell(row, scan.detection || scan.error || "");
          cell(row, scan.sha256 || "");
          scanRows.appendChild(row);
        }
        scansBody.replaceChildren(scanRows);
        if (scans.length === 0) {
          const row = document.createElement("tr");
          const empty = document.createElement("td");
          empty.colSpan = 6;
          empty.className = "empty";
          empty.textContent = "No scan results yet. Start Linux Defense with --scan PATH.";
          row.appendChild(empty);
          scansBody.appendChild(row);
        }
        status.textContent = `Connected | ${events.length} events | ${scans.length} scan results`;
      } catch (error) {
        status.textContent = `Dashboard refresh failed: ${error.message}`;
      }
    }
    uploadForm.addEventListener("submit", async event => {
      event.preventDefault();
      const files = Array.from(uploadFiles.files || []);
      if (files.length === 0 || files.length > 10) {
        uploadStatus.textContent = "Choose between 1 and 10 files.";
        return;
      }
      uploadButton.disabled = true;
      try {
        for (let index = 0; index < files.length; index += 1) {
          const file = files[index];
          if (file.size > maxUploadBytes) {
            throw new Error(`${file.name} exceeds the 25 MiB limit.`);
          }
          uploadStatus.textContent = `Scanning ${file.name} (${index + 1}/${files.length})…`;
          const query = new URLSearchParams({filename: file.name});
          const response = await fetch(`/api/scan-upload?${query}`, {
            method: "POST",
            headers: {"Content-Type": "application/octet-stream"},
            body: file
          });
          const result = await response.json();
          if (!response.ok) throw new Error(result.error || `HTTP ${response.status}`);
          uploadStatus.textContent = `${result.filename}: ${result.status.toUpperCase()} (${result.engine})`;
        }
        await refresh();
      } catch (error) {
        uploadStatus.textContent = `Scan failed: ${error.message}`;
      } finally {
        uploadButton.disabled = false;
      }
    });
    refresh();
    setInterval(refresh, 2000);
  </script>
</body>
</html>
"""


def _handler() -> Type[BaseHTTPRequestHandler]:
    class DashboardHandler(BaseHTTPRequestHandler):
        def _send_json(self, status_code: int, payload: object) -> None:
            content = json.dumps(payload, default=str).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(content)

        def do_GET(self) -> None:
            if self.path == "/":
                content = _PAGE.encode("utf-8")
                content_type = "text/html; charset=utf-8"
            elif self.path == "/api/events":
                content = json.dumps(recent_events(), default=str).encode("utf-8")
                content_type = "application/json; charset=utf-8"
            elif self.path == "/api/scans":
                content = json.dumps(recent_scan_results(), default=str).encode("utf-8")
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

        def do_POST(self) -> None:
            request_path = urlsplit(self.path)
            if request_path.path != "/api/scan-upload":
                self.send_error(404)
                return

            expected_origin = f"http://127.0.0.1:{self.server.server_port}"
            if self.headers.get("Origin") != expected_origin:
                self._send_json(403, {"error": "Uploads must come from this dashboard."})
                return
            if self.headers.get_content_type() != "application/octet-stream":
                self._send_json(415, {"error": "Expected an application/octet-stream file body."})
                return

            try:
                content_length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._send_json(400, {"error": "A valid Content-Length header is required."})
                return
            if content_length < 1:
                self._send_json(400, {"error": "The uploaded file is empty."})
                return
            if content_length > _MAX_UPLOAD_BYTES:
                self._send_json(413, {"error": "The file exceeds the 25 MiB upload limit."})
                return

            supplied_name = parse_qs(request_path.query).get("filename", ["uploaded-file"])[0]
            filename = supplied_name.replace("\\", "/").rsplit("/", 1)[-1].strip()
            filename = "".join(character for character in filename if character.isprintable())[:255]
            if not filename or filename in {".", ".."}:
                self._send_json(400, {"error": "A valid filename is required."})
                return

            file_contents = self.rfile.read(content_length)
            if len(file_contents) != content_length:
                self._send_json(400, {"error": "The uploaded file was incomplete."})
                return

            try:
                with tempfile.TemporaryDirectory(prefix="linux-defense-upload-") as directory:
                    temporary_file = Path(directory) / "upload"
                    temporary_file.write_bytes(file_contents)
                    result = scan_file(temporary_file)
            except OSError as error:
                emit("file_scan_failed", path=filename, source="web_upload", error=str(error))
                self._send_json(500, {"error": f"Could not scan uploaded file: {error}"})
                return

            scan_result = {
                "path": filename,
                "filename": filename,
                "source": "web_upload",
                "status": result.status,
                "engine": result.engine,
                "sha256": result.sha256,
                "detection": result.detection,
                "error": result.error,
            }
            emit("file_scan_result", **scan_result)
            if result.status == "detected":
                recommend(
                    "malware_detected",
                    path=filename,
                    source="web_upload",
                    sha256=result.sha256,
                    engine=result.engine,
                    detection=result.detection or "Unknown detection",
                    suggested_action="Review the detection and verify the file is handled appropriately.",
                )
            elif result.status == "error":
                emit(
                    "file_scan_failed",
                    path=filename,
                    source="web_upload",
                    error=result.error or "Unknown scanner error.",
                )
            self._send_json(200, scan_result)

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
