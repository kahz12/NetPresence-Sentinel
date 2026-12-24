"""Optional stdlib asyncio HTTP observability server, Prometheus exporter, and offline UI."""

import asyncio
import contextlib
import hmac
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any
from urllib.parse import parse_qs, urlsplit

from netpresence import __version__
from netpresence.config import HttpConfig

logger = logging.getLogger(__name__)

_READ_TIMEOUT_SEC = 5.0
_MAX_HEADER_BYTES = 16_384
_MAX_HEADERS = 64
_MAX_BODY_BYTES = 65_536

_DASHBOARD_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'"
)

_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NetPresence Sentinel</title>
<style>
  :root {
    --bg:#0d1117; --panel:#161b22; --border:#30363d; --text:#e6edf3;
    --muted:#8b949e; --ok:#3fb950; --warn:#d29922; --crit:#f85149; --accent:#58a6ff;
  }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg);
         color:var(--text); font-size:14px; line-height:1.45; }
  header { display:flex; flex-wrap:wrap; gap:12px; align-items:center;
           justify-content:space-between; padding:14px 20px;
           border-bottom:1px solid var(--border); background:var(--panel); }
  header h1 { margin:0; font-size:18px; letter-spacing:.2px; }
  .controls { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  input, button { background:#0d1117; color:var(--text); border:1px solid var(--border);
                  border-radius:6px; padding:6px 10px; font-size:13px; }
  button { cursor:pointer; background:#21262d; }
  button:hover { border-color:var(--accent); }
  button.danger:hover { border-color:var(--crit); color:var(--crit); }
  main { max-width:1280px; margin:0 auto; padding:18px 20px; display:grid; gap:18px;
         grid-template-columns:minmax(0,1fr); }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; }
  .card { background:var(--panel); border:1px solid var(--border);
          border-radius:8px; padding:12px; }
  .card .label { color:var(--muted); font-size:12px; }
  .card .value { font-size:22px; font-weight:600; margin-top:4px; }
  section { background:var(--panel); border:1px solid var(--border);
            border-radius:8px; padding:14px; }
  section h2 { margin:0 0 10px 0; font-size:15px; display:flex; justify-content:space-between;
               align-items:center; }
  .table-wrap { overflow-x:auto; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:7px 8px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); font-weight:600; }
  #events-body td:first-child { white-space:nowrap; }
  #events-body td:last-child { min-width:280px; overflow-wrap:anywhere; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
  .badge { display:inline-block; padding:2px 7px; border-radius:999px;
           font-size:11px; font-weight:600; }
  .HOME, .ok { background:rgba(63,185,80,.18); color:var(--ok); }
  .GRACE, .WARNING { background:rgba(210,153,34,.18); color:var(--warn); }
  .AWAY, .INFO { background:rgba(139,148,158,.18); color:var(--muted); }
  .CRITICAL, .bad { background:rgba(248,81,73,.2); color:var(--crit); }
  pre { background:#0d1117; border:1px solid var(--border); border-radius:6px; padding:12px;
        overflow-x:auto; font-size:12px; margin:0; }
  #toast { color:var(--accent); font-size:12px; min-height:18px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>NetPresence Sentinel</h1>
    <div id="toast"></div>
  </div>
  <div class="controls">
    <input id="token" type="password" placeholder="Bearer token (optional)" size="20">
    <button id="btn-refresh">Refresh</button>
    <button id="btn-clear">Clear Alert</button>
    <button id="btn-sweep">Run Sweep</button>
    <button id="btn-reload">Reload Config</button>
  </div>
</header>
<main>
  <div class="cards" id="cards"></div>
  <section>
    <h2>
      <span>Devices</span>
      <span id="device-count" style="color:var(--muted);font-size:12px"></span>
    </h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>State</th><th>Role</th><th>Name / Slug</th><th>MAC</th><th>IP / IPv6</th>
              <th>Vendor &amp; Fingerprint</th><th>Actions</th></tr>
        </thead>
        <tbody id="devices-body"></tbody>
      </table>
    </div>
  </section>
  <section>
    <h2><span>Recent Events &amp; Alerts</span></h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Time (UTC)</th><th>Type</th><th>MAC</th><th>Details</th></tr></thead>
        <tbody id="events-body"></tbody>
      </table>
    </div>
  </section>
  <section>
    <h2><span>Discover Unknown Devices (YAML)</span><button id="btn-copy">Copy YAML</button></h2>
    <pre id="discover-yaml"># Loading...</pre>
  </section>
</main>
<script>
const tokenInput = document.getElementById("token");
tokenInput.value = sessionStorage.getItem("np_token") || "";
tokenInput.addEventListener("change", () => {
  sessionStorage.setItem("np_token", tokenInput.value.trim());
});

function setToast(msg, isErr) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.color = isErr ? "var(--crit)" : "var(--accent)";
}

function authHeaders(extra) {
  const h = Object.assign({}, extra || {});
  const t = tokenInput.value.trim();
  if (t) h["Authorization"] = "Bearer " + t;
  return h;
}

async function apiGet(path) {
  const res = await fetch(path, { headers: authHeaders() });
  if (!res.ok) throw new Error(path + " -> HTTP " + res.status);
  return res.json();
}

async function apiPost(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(body || {})
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function fmtTs(ts) {
  if (!ts || ts <= 0) return "never";
  return new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19);
}

function cell(text, cls) {
  const td = document.createElement("td");
  if (cls) td.className = cls;
  td.textContent = text;
  return td;
}

function renderStatus(data) {
  const cards = document.getElementById("cards");
  cards.textContent = "";
  const m = data.metrics || {};
  const items = [
    ["Online Total", m.online_total ?? 0],
    ["Persons Home", m.persons_home ?? 0],
    ["IoT Online", m.iot_online ?? 0],
    ["Unknown Online", m.untrusted_online ?? 0],
    ["BPF Capture", data.bpf_capturing ? "ACTIVE" : "DOWN"],
    ["MQTT Broker", data.mqtt_connected ? "ONLINE" : "OFFLINE"],
    ["Security Alert", data.security_alert_active ? "ACTIVE" : "CLEAR"]
  ];
  for (const [label, val] of items) {
    const div = document.createElement("div");
    div.className = "card";
    const l = document.createElement("div"); l.className = "label"; l.textContent = label;
    const v = document.createElement("div"); v.className = "value"; v.textContent = String(val);
    div.append(l, v);
    cards.appendChild(div);
  }

  const tbody = document.getElementById("devices-body");
  tbody.textContent = "";
  const devices = data.devices || [];
  document.getElementById("device-count").textContent = devices.length + " tracked";
  for (const d of devices) {
    const tr = document.createElement("tr");
    const stTd = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "badge " + d.state;
    badge.textContent = d.state;
    stTd.appendChild(badge);
    tr.appendChild(stTd);
    tr.appendChild(cell(d.role));
    tr.appendChild(cell(d.name ? d.name + " (" + (d.slug || "-") + ")" : (d.slug || "-")));
    const macTd = document.createElement("td");
    const macCode = document.createElement("code"); macCode.textContent = d.mac;
    macTd.appendChild(macCode);
    tr.appendChild(macTd);
    const ips = [d.ip, d.ipv6].filter(Boolean).join(" / ") || d.ipv6_link_local || "-";
    tr.appendChild(cell(ips));
    const fp = [d.vendor || (d.is_randomized ? "Randomized MAC" : "-"), d.model, d.os_hint]
      .filter(Boolean).join(" | ");
    tr.appendChild(cell(fp));
    const actTd = document.createElement("td");
    if (d.role === "iot" && d.slug) {
      const btn = document.createElement("button");
      btn.textContent = "Reset Baseline";
      btn.addEventListener("click", async () => {
        try {
          const r = await apiPost("/api/reset-baseline", { target: d.slug });
          setToast(
            "Baseline reset for " + d.slug + " (" + r.ports_deleted +
            " ports, " + r.dns_deleted + " DNS)"
          );
        } catch (err) { setToast(err.message, true); }
      });
      actTd.appendChild(btn);
    }
    tr.appendChild(actTd);
    tbody.appendChild(tr);
  }
}

function renderEvents(data) {
  const tbody = document.getElementById("events-body");
  tbody.textContent = "";
  for (const ev of (data.events || [])) {
    const tr = document.createElement("tr");
    tr.appendChild(cell(fmtTs(ev.timestamp)));
    tr.appendChild(cell(ev.event_type));
    const macTd = document.createElement("td");
    const code = document.createElement("code"); code.textContent = ev.mac;
    macTd.appendChild(code);
    tr.appendChild(macTd);
    tr.appendChild(cell(JSON.stringify(ev.payload)));
    tbody.appendChild(tr);
  }
}

async function refreshAll() {
  try {
    const [status, events, disc] = await Promise.all([
      apiGet("/api/status"),
      apiGet("/api/events?limit=30"),
      apiGet("/api/discover")
    ]);
    renderStatus(status);
    renderEvents(events);
    document.getElementById("discover-yaml").textContent = disc.yaml || "# No unknown devices.";
    setToast("Updated " + new Date().toLocaleTimeString());
  } catch (err) {
    setToast(err.message, true);
  }
}

document.getElementById("btn-refresh").addEventListener("click", refreshAll);
document.getElementById("btn-clear").addEventListener("click", async () => {
  try { await apiPost("/api/clear-alert"); setToast("Security alert cleared"); refreshAll(); }
  catch (e) { setToast(e.message, true); }
});
document.getElementById("btn-sweep").addEventListener("click", async () => {
  try {
    const r = await apiPost("/api/sweep");
    setToast("Sweep finished (" + r.responders + " responders)");
    refreshAll();
  } catch (e) { setToast(e.message, true); }
});
document.getElementById("btn-reload").addEventListener("click", async () => {
  try { const r = await apiPost("/api/reload"); setToast(r.message || "Reloaded"); refreshAll(); }
  catch (e) { setToast(e.message, true); }
});
document.getElementById("btn-copy").addEventListener("click", async () => {
  const text = document.getElementById("discover-yaml").textContent;
  try { await navigator.clipboard.writeText(text); setToast("Copied YAML to clipboard"); }
  catch { setToast("Select and copy the YAML block manually", true); }
});

refreshAll();
setInterval(refreshAll, 15000);
</script>
</body>
</html>
"""


@dataclass(frozen=True, slots=True)
class HttpCallbacks:
    """Async/sync daemon hooks exposed by `LocalHttpServer`."""

    get_health: Callable[[], dict[str, Any]]
    get_status: Callable[[], dict[str, Any]]
    get_events: Callable[[int], Awaitable[list[dict[str, Any]]]]
    get_discover: Callable[[], dict[str, Any]]
    on_clear_alert: Callable[[], Awaitable[None]]
    on_sweep: Callable[[], Awaitable[int]]
    on_reload: Callable[[], Awaitable[tuple[bool, str]]]
    on_reset_baseline: Callable[[str], Awaitable[tuple[int, int]]]


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def format_prometheus_metrics(health: dict[str, Any]) -> str:
    """Render Prometheus/OpenMetrics text exposition from a daemon health snapshot."""
    metrics = health.get("metrics", {})
    alert_counts: dict[tuple[str, str], int] = health.get("alert_counts", {})
    bpf_val = 1 if health.get("bpf_capturing") else 0
    mqtt_val = 1 if health.get("mqtt_connected") else 0
    uptime = float(health.get("uptime_sec", 0.0))
    mqtt_dropped = int(health.get("mqtt_dropped_total", 0))

    lines = [
        "# HELP netpresence_up Whether NetPresence Sentinel HTTP server is reachable.",
        "# TYPE netpresence_up gauge",
        "netpresence_up 1",
        "# HELP netpresence_bpf_capturing Whether passive BPF capture is currently active.",
        "# TYPE netpresence_bpf_capturing gauge",
        f"netpresence_bpf_capturing {bpf_val}",
        "# HELP netpresence_mqtt_connected Whether the MQTT broker connection is active.",
        "# TYPE netpresence_mqtt_connected gauge",
        f"netpresence_mqtt_connected {mqtt_val}",
        "# HELP netpresence_uptime_seconds Daemon uptime in seconds.",
        "# TYPE netpresence_uptime_seconds gauge",
        f"netpresence_uptime_seconds {uptime:.3f}",
        "# HELP netpresence_devices_online Online devices (HOME + GRACE) grouped by role.",
        "# TYPE netpresence_devices_online gauge",
        f'netpresence_devices_online{{role="person"}} {int(metrics.get("persons_home", 0))}',
        f'netpresence_devices_online{{role="iot"}} {int(metrics.get("iot_online", 0))}',
        f'netpresence_devices_online{{role="infra"}} {int(metrics.get("infra_online", 0))}',
        f'netpresence_devices_online{{role="untrusted"}} {int(metrics.get("untrusted_online", 0))}',
        "# HELP netpresence_alerts_emitted_total Total security alerts emitted since startup.",
        "# TYPE netpresence_alerts_emitted_total counter",
    ]
    for (alert_type, severity), count in sorted(alert_counts.items()):
        t_lbl = _escape_prom_label(alert_type)
        s_lbl = _escape_prom_label(severity)
        lines.append(
            f'netpresence_alerts_emitted_total{{type="{t_lbl}",severity="{s_lbl}"}} {int(count)}'
        )
    lines.extend(
        [
            "# HELP netpresence_mqtt_dropped_total Outbound MQTT messages dropped on overflow.",
            "# TYPE netpresence_mqtt_dropped_total counter",
            f"netpresence_mqtt_dropped_total {mqtt_dropped}",
            "",
        ]
    )
    return "\n".join(lines)


class _HttpParseError(Exception):
    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class LocalHttpServer:
    """Minimal hardened asyncio HTTP/1.1 server for local observability and control."""

    def __init__(self, config: HttpConfig, callbacks: HttpCallbacks) -> None:
        self._config = config
        self._auth_token = config.auth_token.strip()
        self._callbacks = callbacks
        self._server: asyncio.Server | None = None
        self._bound_port: int | None = None

    @property
    def bound_port(self) -> int | None:
        """Actual TCP port bound by the listening socket (useful when configured with port 0)."""
        return self._bound_port

    def update_auth_token(self, token: str) -> None:
        """Update the bearer authentication token live during hot-reload."""
        self._auth_token = token.strip()

    def _is_authenticated(self, headers: dict[str, str]) -> bool:
        if not self._auth_token:
            return False
        auth = headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return False
        supplied = auth[7:].strip()
        return hmac.compare_digest(supplied, self._auth_token)

    async def start(self) -> None:
        """Bind the listening TCP socket on `http.host:http.port`."""
        if self._server is not None:
            return
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self._config.host,
            port=self._config.port,
        )
        if self._server.sockets:
            self._bound_port = int(self._server.sockets[0].getsockname()[1])
        logger.info(
            "Local HTTP server listening on http://%s:%s (auth=%s)",
            self._config.host,
            self._bound_port or self._config.port,
            "bearer" if self._auth_token else "none",
        )

    async def stop(self) -> None:
        """Close the HTTP server socket cleanly."""
        if self._server is None:
            return
        self._server.close()
        with contextlib.suppress(OSError):
            await self._server.wait_closed()
        self._server = None
        self._bound_port = None
        logger.info("Local HTTP server stopped")

    async def run(self, stop_event: asyncio.Event) -> None:
        """Serve HTTP requests until `stop_event` fires."""
        await self.start()
        try:
            await stop_event.wait()
        finally:
            await self.stop()

    async def _read_request(
        self,
        reader: asyncio.StreamReader,
    ) -> tuple[str, str, dict[str, str], bytes]:
        raw_head = await asyncio.wait_for(
            reader.readuntil(b"\r\n\r\n"),
            timeout=_READ_TIMEOUT_SEC,
        )
        if len(raw_head) > _MAX_HEADER_BYTES:
            raise _HttpParseError(HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, "Headers too large")

        head_text = raw_head[:-4].decode("latin-1")
        lines = head_text.split("\r\n")
        if not lines or len(lines) - 1 > _MAX_HEADERS:
            raise _HttpParseError(HTTPStatus.BAD_REQUEST, "Malformed HTTP request")

        request_parts = lines[0].split(" ")
        if len(request_parts) != 3 or not request_parts[2].startswith("HTTP/"):
            raise _HttpParseError(HTTPStatus.BAD_REQUEST, "Malformed request line")
        method, target, _version = request_parts

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" not in line:
                raise _HttpParseError(HTTPStatus.BAD_REQUEST, "Malformed header line")
            key, val = line.split(":", 1)
            headers[key.strip().lower()] = val.strip()

        content_length = 0
        if "content-length" in headers:
            try:
                content_length = int(headers["content-length"])
            except ValueError:
                raise _HttpParseError(HTTPStatus.BAD_REQUEST, "Invalid Content-Length") from None
            if content_length < 0:
                raise _HttpParseError(HTTPStatus.BAD_REQUEST, "Invalid Content-Length")
            if content_length > _MAX_BODY_BYTES:
                raise _HttpParseError(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    "Request body too large",
                )

        body = b""
        if content_length > 0:
            body = await asyncio.wait_for(
                reader.readexactly(content_length),
                timeout=_READ_TIMEOUT_SEC,
            )
        return method.upper(), target, headers, body

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: HTTPStatus,
        body: bytes,
        *,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        header_lines = [
            f"HTTP/1.1 {status.value} {status.phrase}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Connection: close",
            "X-Content-Type-Options: nosniff",
            "X-Frame-Options: DENY",
            "Referrer-Policy: no-referrer",
            "Cache-Control: no-store",
        ]
        if extra_headers:
            for key, val in extra_headers.items():
                header_lines.append(f"{key}: {val}")
        raw = ("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1")
        writer.write(raw)
        if not head_only:
            writer.write(body)
        await writer.drain()

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: HTTPStatus,
        payload: dict[str, Any],
        *,
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        await self._send_response(
            writer,
            status,
            body,
            content_type="application/json; charset=utf-8",
            extra_headers=extra_headers,
            head_only=head_only,
        )

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            method, target, headers, body = await self._read_request(reader)
        except asyncio.IncompleteReadError:
            return
        except asyncio.LimitOverrunError:
            with contextlib.suppress(OSError):
                await self._send_json(
                    writer,
                    HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE,
                    {"error": "Headers too large"},
                )
            return
        except TimeoutError:
            with contextlib.suppress(OSError):
                await self._send_json(
                    writer,
                    HTTPStatus.REQUEST_TIMEOUT,
                    {"error": "Request timeout"},
                )
            return
        except _HttpParseError as exc:
            with contextlib.suppress(OSError):
                await self._send_json(writer, exc.status, {"error": exc.message})
            return
        except OSError:
            return
        else:
            try:
                await self._route_request(writer, method, target, headers, body)
            except Exception:
                logger.exception("Unhandled error serving local HTTP request")
                with contextlib.suppress(OSError):
                    await self._send_json(
                        writer,
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        {"error": "Internal server error"},
                    )
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    async def _route_request(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        target: str,
        headers: dict[str, str],
        body: bytes,
    ) -> None:
        parsed = urlsplit(target)
        path = parsed.path
        query = parse_qs(parsed.query)
        head_only = method == "HEAD"

        if method not in ("GET", "HEAD", "POST"):
            await self._send_json(
                writer,
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"error": "Method not allowed"},
                extra_headers={"Allow": "GET, HEAD, POST"},
            )
            return

        authenticated = self._is_authenticated(headers)

        if method in ("GET", "HEAD"):
            if path == "/":
                await self._send_response(
                    writer,
                    HTTPStatus.OK,
                    _DASHBOARD_HTML.encode("utf-8"),
                    content_type="text/html; charset=utf-8",
                    extra_headers={"Content-Security-Policy": _DASHBOARD_CSP},
                    head_only=head_only,
                )
                return

            if path == "/healthz":
                health = self._callbacks.get_health()
                ok = bool(health.get("bpf_capturing", False))
                status = HTTPStatus.OK if ok else HTTPStatus.SERVICE_UNAVAILABLE
                if not self._config.is_loopback and self._auth_token and not authenticated:
                    payload: dict[str, Any] = {"status": "ok" if ok else "degraded"}
                else:
                    payload = {
                        "status": "ok" if ok else "degraded",
                        "version": __version__,
                        "bpf_capturing": ok,
                        "mqtt_connected": bool(health.get("mqtt_connected", False)),
                        "uptime_sec": round(float(health.get("uptime_sec", 0.0)), 1),
                        "devices_online": int(health.get("devices_online", 0)),
                    }
                await self._send_json(writer, status, payload, head_only=head_only)
                return

            # Require Bearer auth on `/metrics` and `/api/*` whenever `http.auth_token` is set.
            if path in ("/metrics", "/api/status", "/api/events", "/api/discover"):
                if self._auth_token and not authenticated:
                    await self._send_json(
                        writer,
                        HTTPStatus.UNAUTHORIZED,
                        {"error": "Unauthorized"},
                        extra_headers={"WWW-Authenticate": "Bearer"},
                        head_only=head_only,
                    )
                    return

                if path == "/metrics":
                    text = format_prometheus_metrics(self._callbacks.get_health())
                    await self._send_response(
                        writer,
                        HTTPStatus.OK,
                        text.encode("utf-8"),
                        content_type="text/plain; version=0.0.4; charset=utf-8",
                        head_only=head_only,
                    )
                    return

                if path == "/api/status":
                    await self._send_json(
                        writer,
                        HTTPStatus.OK,
                        self._callbacks.get_status(),
                        head_only=head_only,
                    )
                    return

                if path == "/api/events":
                    raw_limit = query.get("limit", ["50"])[0]
                    try:
                        limit = max(1, min(200, int(raw_limit)))
                    except ValueError:
                        await self._send_json(
                            writer,
                            HTTPStatus.BAD_REQUEST,
                            {"error": "Invalid limit parameter"},
                            head_only=head_only,
                        )
                        return
                    events = await self._callbacks.get_events(limit)
                    await self._send_json(
                        writer,
                        HTTPStatus.OK,
                        {"events": events},
                        head_only=head_only,
                    )
                    return

                if path == "/api/discover":
                    await self._send_json(
                        writer,
                        HTTPStatus.OK,
                        self._callbacks.get_discover(),
                        head_only=head_only,
                    )
                    return

            await self._send_json(
                writer,
                HTTPStatus.NOT_FOUND,
                {"error": "Not found"},
                head_only=head_only,
            )
            return

        # Operational `POST /api/*` endpoints always require a configured and valid Bearer token.
        if path in ("/api/clear-alert", "/api/sweep", "/api/reload", "/api/reset-baseline"):
            if not self._auth_token:
                await self._send_json(
                    writer,
                    HTTPStatus.FORBIDDEN,
                    {"error": "POST actions require http.auth_token to be configured"},
                )
                return
            if not authenticated:
                await self._send_json(
                    writer,
                    HTTPStatus.UNAUTHORIZED,
                    {"error": "Unauthorized"},
                    extra_headers={"WWW-Authenticate": "Bearer"},
                )
                return

            if path == "/api/clear-alert":
                await self._callbacks.on_clear_alert()
                await self._send_json(writer, HTTPStatus.OK, {"ok": True})
                return

            if path == "/api/sweep":
                responders = await self._callbacks.on_sweep()
                await self._send_json(writer, HTTPStatus.OK, {"ok": True, "responders": responders})
                return

            if path == "/api/reload":
                ok, message = await self._callbacks.on_reload()
                status = HTTPStatus.OK if ok else HTTPStatus.UNPROCESSABLE_ENTITY
                key = "message" if ok else "error"
                await self._send_json(writer, status, {"ok": ok, key: message})
                return

            if path == "/api/reset-baseline":
                try:
                    parsed_body = json.loads(body.decode("utf-8")) if body else {}
                except ValueError:
                    await self._send_json(
                        writer,
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Invalid JSON body"},
                    )
                    return
                target_id = parsed_body.get("target") if isinstance(parsed_body, dict) else None
                if not isinstance(target_id, str) or not target_id.strip():
                    await self._send_json(
                        writer,
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Field 'target' (device slug or MAC) is required"},
                    )
                    return
                try:
                    ports_deleted, dns_deleted = await self._callbacks.on_reset_baseline(
                        target_id.strip()
                    )
                except ValueError as exc:
                    await self._send_json(writer, HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                    return
                await self._send_json(
                    writer,
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "ports_deleted": ports_deleted,
                        "dns_deleted": dns_deleted,
                    },
                )
                return

        await self._send_json(writer, HTTPStatus.NOT_FOUND, {"error": "Not found"})
