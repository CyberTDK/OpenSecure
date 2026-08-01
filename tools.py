"""Log-query tools. Plain Python over the dummy log files -- no LLM in here.

Every row a tool returns carries {"raw", "source", "line"}. The line number is
mandatory: it is what makes an AI claim checkable against the file on disk.
"""
import re
from datetime import datetime

import config
from config import DEFAULT_DATE, LOG_FILES, MAX_TOOL_ROWS

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

_WEB_RE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\]')
_AUTH_RE = re.compile(r'^(?P<mon>\w{3})\s+(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<msg>.*)$')
_FW_RE = re.compile(r'^(?P<ts>\S+) (?P<dev>\S+) (?P<fields>.*)$')


class ToolError(Exception):
    """Bad arguments from the model. Recoverable -- fed back into the prompt."""


# ---------------------------------------------------------------------------
# file access
# ---------------------------------------------------------------------------
_LINE_CACHE = {}          # source -> (fingerprint, lines)


def read_lines(source: str) -> tuple:
    """1-indexed access to a log file. Returns a tuple of lines.

    Cached against the file's mtime and size, so appended or rewritten logs are
    picked up on the next query without re-reading unchanged files every time.
    This is what lets the citation view show the file as it is *now* rather than
    as it was when the process started.
    """
    path = LOG_FILES.get(source)
    if path is None:
        raise ToolError(f"unknown log source {source!r}; known: {sorted(LOG_FILES)}")
    st = path.stat()
    fingerprint = (st.st_mtime_ns, st.st_size)
    hit = _LINE_CACHE.get(source)
    if hit and hit[0] == fingerprint:
        return hit[1]
    lines = tuple(path.read_text(encoding="utf-8").splitlines())
    _LINE_CACHE[source] = (fingerprint, lines)
    return lines


def get_line(source: str, line: int) -> str | None:
    """The raw text at source:line, or None if out of range."""
    lines = read_lines(source)
    if not isinstance(line, int) or line < 1 or line > len(lines):
        return None
    return lines[line - 1]


def read_context(source: str, line: int, radius: int = 6) -> dict:
    """Surrounding lines for a citation popover."""
    lines = read_lines(source)
    line = max(1, min(int(line), len(lines)))
    lo, hi = max(1, line - radius), min(len(lines), line + radius)
    return {
        "source": source,
        "line": line,
        "total_lines": len(lines),
        "context": [{"line": n, "raw": lines[n - 1], "is_match": n == line}
                    for n in range(lo, hi + 1)],
    }


# ---------------------------------------------------------------------------
# time handling
# ---------------------------------------------------------------------------
def parse_bound(value) -> datetime | None:
    """Lenient parse of a start/end bound the model produced.

    Accepts '02:17', '02:17:30', '2026-07-31T02:17:30Z', '2026-07-31 02:17:30'.
    Anything unparseable is treated as 'no bound' rather than crashing the loop.
    """
    if value in (None, "", "null"):
        return None
    s = str(value).strip().replace("Z", "").replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%H:%M:%S", "%H:%M"):
        try:
            dt = datetime.strptime(s, fmt)
        except ValueError:
            continue
        if fmt.startswith("%H"):
            d = datetime.strptime(DEFAULT_DATE, "%Y-%m-%d")
            dt = dt.replace(year=d.year, month=d.month, day=d.day)
        return dt
    return None


_ISO_LEAD = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?Z?\b")


def _line_time(source: str, raw: str) -> datetime | None:
    # Converted sources (Northwind) lead with an ISO 8601 timestamp.
    m = _ISO_LEAD.match(raw)
    if m:
        try:
            return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None
    try:
        if source == "web_access.log":
            m = _WEB_RE.match(raw)
            return datetime.strptime(m.group("ts").split()[0], "%d/%b/%Y:%H:%M:%S") if m else None
        if source == "auth.log":
            m = _AUTH_RE.match(raw)
            if not m:
                return None
            year = int(DEFAULT_DATE[:4])
            return datetime(year, MONTHS[m.group("mon")], int(m.group("day")),
                            *map(int, m.group("time").split(":")))
        if source == "firewall.log":
            m = _FW_RE.match(raw)
            return datetime.strptime(m.group("ts"), "%Y-%m-%dT%H:%M:%SZ") if m else None
    except (ValueError, KeyError, AttributeError):
        return None
    return None


def _in_window(source, raw, start, end) -> bool:
    if start is None and end is None:
        return True
    t = _line_time(source, raw)
    if t is None:
        return True          # never hide a line just because we can't date it
    if start and t < start:
        return False
    if end and t > end:
        return False
    return True


def _rows(source, predicate, start, end):
    lo, hi = parse_bound(start), parse_bound(end)
    out, total = [], 0
    for n, raw in enumerate(read_lines(source), start=1):
        if not _in_window(source, raw, lo, hi):
            continue
        if not predicate(raw):
            continue
        total += 1
        if len(out) < MAX_TOOL_ROWS:
            out.append({"raw": raw, "source": source, "line": n})
    return out, total


# ---------------------------------------------------------------------------
# the tools the model may call
# ---------------------------------------------------------------------------
def query_web_logs(src_ip=None, start=None, end=None, contains=None):
    """nginx access log for web-01. Filter by client IP, time window, substring."""
    def pred(raw):
        if src_ip and not raw.startswith(f"{src_ip} "):
            return False
        if contains and contains.lower() not in raw.lower():
            return False
        return True
    rows, total = _rows("web_access.log", pred, start, end)
    return {"rows": rows, "matched": total, "returned": len(rows)}


def query_auth_logs(host=None, user=None, start=None, end=None):
    """Linux auth.log across web-01 and db-01. Filter by host, username, window."""
    def pred(raw):
        m = _AUTH_RE.match(raw)
        if host and (not m or m.group("host") != host):
            return False
        if user and not re.search(rf"\b{re.escape(user)}\b", raw):
            return False
        return True
    rows, total = _rows("auth.log", pred, start, end)
    return {"rows": rows, "matched": total, "returned": len(rows)}


def query_firewall(host=None, ip=None, start=None, end=None):
    """Perimeter firewall log. Filter by the host the flow belongs to, an IP
    appearing as either SRC or DST, and a time window."""
    def pred(raw):
        if host and f"HOST={host}" not in raw:
            return False
        if ip and (f"SRC={ip} " not in raw + " " and f"DST={ip} " not in raw + " "):
            return False
        return True
    rows, total = _rows("firewall.log", pred, start, end)
    return {"rows": rows, "matched": total, "returned": len(rows)}


def finish(verdict=None, **_):
    """End the investigation with a one-paragraph verdict."""
    return {"verdict": verdict or "(no verdict text supplied)"}


# ---------------------------------------------------------------------------
# Northwind dataset (INC-2026-0731-001): five converted sources.
# Lines are "<iso ts> <source> <event_id> key=value ..." so one field reader
# serves every tool below.
# ---------------------------------------------------------------------------
def field(raw: str, key: str):
    m = re.search(rf'(?:^|\s){re.escape(key)}=(?:"([^"]*)"|(\S+))', raw)
    if not m:
        return None
    return m.group(1) if m.group(1) is not None else m.group(2)


def _num(raw, key):
    v = field(raw, key)
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _match(raw, contains=None, **exact):
    if contains and contains.lower() not in raw.lower():
        return False
    for key, want in exact.items():
        if want is None:
            continue
        got = field(raw, key)
        if got is None or str(want).lower() not in got.lower():
            return False
    return True


def query_okta(user=None, ip=None, event=None, outcome=None, contains=None,
               start=None, end=None):
    """Okta identity events: logins, MFA, policy evaluation, group and SSO changes."""
    rows, total = _rows("okta.log",
                        lambda r: _match(r, contains, user=user, ip=ip,
                                         event=event, outcome=outcome),
                        start, end)
    return {"rows": rows, "matched": total, "returned": len(rows)}


def query_guardduty(label=None, ip=None, principal=None, contains=None,
                    min_severity=None, start=None, end=None):
    """AWS GuardDuty findings. label is LOW/MEDIUM/HIGH; min_severity is 0-10."""
    def pred(raw):
        if not _match(raw, contains, label=label, ip=ip, principal=principal):
            return False
        if min_severity is not None:
            sev = _num(raw, "severity")
            if sev is None or sev < float(min_severity):
                return False
        return True
    rows, total = _rows("guardduty.log", pred, start, end)
    return {"rows": rows, "matched": total, "returned": len(rows)}


def query_portal_logs(user=None, client_ip=None, path=None, contains=None,
                      min_bytes=None, start=None, end=None):
    """Northwind Admin Portal access log on webapp-prod-02."""
    def pred(raw):
        if not _match(raw, contains, user=user, client_ip=client_ip, path=path):
            return False
        if min_bytes is not None:
            b = _num(raw, "bytes")
            if b is None or b < float(min_bytes):
                return False
        return True
    rows, total = _rows("portal_access.log", pred, start, end)
    return {"rows": rows, "matched": total, "returned": len(rows)}


def query_ngfw(ip=None, action=None, log_type=None, contains=None,
               min_bytes_sent=None, start=None, end=None):
    """Palo Alto NGFW traffic and threat logs. ip matches src or dst."""
    def pred(raw):
        if not _match(raw, contains, action=action, log_type=log_type):
            return False
        if ip and ip not in (field(raw, "src") or "") and ip not in (field(raw, "dst") or ""):
            if ip != field(raw, "resolved_ip"):
                return False
        if min_bytes_sent is not None:
            b = _num(raw, "bytes_sent")
            if b is None or b < float(min_bytes_sent):
                return False
        return True
    rows, total = _rows("ngfw.log", pred, start, end)
    return {"rows": rows, "matched": total, "returned": len(rows)}


def query_asset_context(record=None, contains=None):
    """Overmind infrastructure context: ownership, IAM drift, data classification,
    blast radius, control state. Context about the estate, not telemetry."""
    rows, total = _rows("asset_context.log",
                        lambda r: _match(r, contains, record=record), None, None)
    return {"rows": rows, "matched": total, "returned": len(rows)}


CLASSIC_TOOLS = {
    "query_web_logs": query_web_logs,
    "query_auth_logs": query_auth_logs,
    "query_firewall": query_firewall,
    "finish": finish,
}

CLASSIC_SPEC = """- query_web_logs(src_ip=None, start=None, end=None, contains=None)
    nginx access log for the public web server web-01 (10.0.1.10).
- query_auth_logs(host=None, user=None, start=None, end=None)
    Linux auth.log covering web-01 and db-01. host is "web-01" or "db-01".
- query_firewall(host=None, ip=None, start=None, end=None)
    Perimeter firewall flows. ip matches an address in either SRC or DST.
- finish(verdict="<one paragraph>")
    Call this once you can explain the whole incident.

Times are "HH:MM:SS" on 2026-07-31. Omit an argument to leave it unfiltered."""

NORTHWIND_TOOLS = {
    "query_okta": query_okta,
    "query_guardduty": query_guardduty,
    "query_portal_logs": query_portal_logs,
    "query_ngfw": query_ngfw,
    "query_asset_context": query_asset_context,
    "finish": finish,
}

NORTHWIND_SPEC = """- query_okta(user=None, ip=None, event=None, outcome=None, contains=None, start=None, end=None)
    Okta identity events: logins, MFA verification, sign-on policy, group membership, SSO.
- query_guardduty(label=None, ip=None, principal=None, min_severity=None, contains=None, start=None, end=None)
    AWS GuardDuty findings. label is LOW/MEDIUM/HIGH, min_severity is 0-10.
- query_portal_logs(user=None, client_ip=None, path=None, min_bytes=None, contains=None, start=None, end=None)
    Northwind Admin Portal request log on webapp-prod-02.
- query_ngfw(ip=None, action=None, log_type=None, min_bytes_sent=None, contains=None, start=None, end=None)
    Palo Alto NGFW. log_type is TRAFFIC or THREAT; ip matches src or dst.
- query_asset_context(record=None, contains=None)
    Overmind infrastructure context, NOT telemetry. record is one of:
    identity_asset, network_asset_resolution, iam_role_context,
    data_asset_classification, blast_radius_assessment, control_state,
    egress_path_analysis, change_history, ownership_and_escalation.
    Use it to resolve an IP or ARN to an owner, or to judge impact.
- finish(verdict="<one paragraph>")
    Call this once you can explain the whole incident.

Times are "HH:MM:SS" on 2026-07-31 (UTC). Omit an argument to leave it unfiltered.
Identifiers correlate across sources: a user in Okta appears in the portal log, an
IP appears in every source, a private IP resolves to a host and an AWS instance
through query_asset_context."""

TOOLS = NORTHWIND_TOOLS if config.DATASET == "northwind" else CLASSIC_TOOLS
TOOL_SPEC = NORTHWIND_SPEC if config.DATASET == "northwind" else CLASSIC_SPEC


def run_tool(name: str, args: dict) -> dict:
    """Dispatch with defensive arg handling; never raises."""
    fn = TOOLS.get(name)
    if fn is None:
        return {"error": f"unknown tool {name!r}. Available: {sorted(TOOLS)}"}
    if not isinstance(args, dict):
        args = {}
    clean = {k: v for k, v in args.items() if v not in ("", "null", "None")}
    try:
        return fn(**clean)
    except TypeError as e:
        return {"error": f"bad arguments for {name}: {e}"}
    except ToolError as e:
        return {"error": str(e)}
    except Exception as e:                                  # noqa: BLE001
        return {"error": f"{type(e).__name__} while running {name}: {e}"}


def summarise_result(name: str, result: dict, max_rows: int) -> str:
    """Compress a tool result to a few lines before it goes back in the prompt."""
    if "error" in result:
        return f"ERROR: {result['error']}"
    if name == "finish":
        return result.get("verdict", "")
    rows = result.get("rows", [])
    if not rows:
        return "0 matching lines."
    head = [f"{r['source']}:{r['line']}: {r['raw']}" for r in rows[:max_rows]]
    tail = ""
    if result.get("matched", 0) > len(head):
        tail = f"\n... {result['matched'] - len(head)} further matching lines not shown."
    return f"{result['matched']} matching lines.\n" + "\n".join(head) + tail


if __name__ == "__main__":
    import json
    print("query_web_logs(src_ip='203.0.113.66') ->")
    r = query_web_logs(src_ip="203.0.113.66")
    print(json.dumps(r["rows"][:3], indent=2), f"\n  matched={r['matched']}\n")

    print("query_auth_logs(host='db-01', user='svc_deploy') ->")
    r = query_auth_logs(host="db-01", user="svc_deploy")
    print(json.dumps(r["rows"][:2], indent=2), f"\n  matched={r['matched']}\n")

    print("query_firewall(host='db-01', start='02:00:00') ->")
    r = query_firewall(host="db-01", start="02:00:00")
    print(json.dumps(r["rows"], indent=2), f"\n  matched={r['matched']}\n")

    print("read_context('web_access.log', 19, radius=2) ->")
    print(json.dumps(read_context("web_access.log", 19, radius=2), indent=2))
