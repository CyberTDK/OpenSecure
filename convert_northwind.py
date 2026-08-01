"""Convert the Northwind incident dataset (INC-2026-0731-001) into the
line-oriented form this app can cite.

    python3 convert_northwind.py [source_dir]

Source: five JSON exports produced by a teammate, one per product.
Output: data_northwind/, one text log per source plus an alert queue.

WHY A CONVERSION IS NEEDED
The citation guarantee in this project is "source file + line number, re-read
from disk". A JSON array has no stable line identity, so every event is
rendered as exactly one self-contained text line that keeps its original
event_id. Nothing is invented: provenance.json maps every output line back to
the original file and event_id so you can prove the mapping to a judge.

THE ONE EXCEPTION: benign background traffic (event ids prefixed BG-) is added
by this script and is NOT from the teammate's dataset. Their export contains
only the incident, so the noise filter would have nothing to demote. Background
events are clearly marked here, in provenance.json, and in the alert reasons.
"""
import json
import sys
from datetime import datetime
from pathlib import Path

from config import DATASETS

OUT = DATASETS["northwind"]["dir"]
DEFAULT_SRC = Path.home() / "Downloads" / "incident_demo_dataset"

ATTACKER = "45.133.192.87"
VICTIM = "j.morris@northwind-corp.com"
HOST_PRIV = "10.42.7.19"
HOST_PUB = "198.51.100.20"
WEBAPP = "webapp-prod-02"


# ---------------------------------------------------------------------------
# line rendering
# ---------------------------------------------------------------------------
def fmt(ts, source, event_id, fields):
    """One event -> one self-contained, greppable text line."""
    parts = [f"{ts} {source} {event_id}"]
    for key, value in fields:
        if value is None or value == "" or value == []:
            continue
        if isinstance(value, (list, tuple)):
            value = ",".join(str(v) for v in value)
        text = str(value)
        if " " in text or '"' in text:
            text = '"' + text.replace('"', "'") + '"'
        parts.append(f"{key}={text}")
    return " ".join(parts)


def ts_key(line):
    raw = line.split(" ", 1)[0].rstrip("Z")
    for f in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(raw, f)
        except ValueError:
            continue
    return datetime.min


# ---------------------------------------------------------------------------
# per-source converters
# ---------------------------------------------------------------------------
def conv_okta(doc):
    out = []
    for e in doc["events"]:
        actor = e.get("actor", {})
        client = e.get("client", {})
        geo = e.get("geographical_context", {})
        outcome = e.get("outcome", {})
        risk = e.get("risk", {})
        targets = "; ".join(
            f"{t.get('type')}:{t.get('display_name') or t.get('alternate_id') or t.get('id')}"
            for t in e.get("target", []) or [])
        out.append((e["event_id"], fmt(e["timestamp"], "okta", e["event_id"], [
            ("event", e.get("event_type")),
            ("outcome", outcome.get("result")),
            ("reason", outcome.get("reason")),
            ("severity", e.get("severity")),
            ("user", actor.get("alternate_id")),
            ("ip", client.get("ip_address")),
            ("country", geo.get("country")),
            ("city", geo.get("city")),
            ("asn", geo.get("asn")),
            ("session", (e.get("authentication_context") or {}).get("external_session_id")),
            ("factor", (e.get("factor") or {}).get("type")),
            ("attempt", e.get("attempt_number")),
            ("factors_removed", e.get("factors_removed")),
            ("target", targets),
            ("app", next((t.get("display_name") for t in e.get("target", []) or []
                          if t.get("type") == "AppInstance"), None)),
            ("saml_role", (e.get("saml_assertion") or {}).get("requested_role_attribute")),
            ("oidc_scopes", (e.get("oidc") or {}).get("scopes")),
            ("zone", (e.get("policy") or {}).get("network_zone")),
            ("zone_blocked", (e.get("policy") or {}).get("zone_blocked")),
            ("risk", risk.get("level")),
            ("risk_reasons", risk.get("reasons")),
            ("changed", [c["attribute"] for c in e.get("changed_attributes", []) or []]),
            ("msg", e.get("display_message")),
            ("note", e.get("note")),
        ])))
    return out


def conv_guardduty(doc):
    out = []
    for f in doc["findings"]:
        svc = f.get("service", {})
        akd = (f.get("resource", {}).get("access_key_details") or {})
        inst = (f.get("resource", {}).get("instance_details") or {})
        buckets = [b.get("name") for b in
                   (f.get("resource", {}).get("s3_bucket_details") or [])]
        rip = (svc.get("remote_ip_details") or {}).get("ip_address")
        out.append((f["event_id"], fmt(f["timestamp"], "guardduty", f["event_id"], [
            ("type", f.get("type")),
            ("severity", f.get("severity")),
            ("label", f.get("severity_label")),
            ("confidence", f.get("confidence")),
            ("count", f.get("count")),
            ("principal", akd.get("principal_id")),
            ("role", akd.get("user_name")),
            ("access_key", akd.get("access_key_id")),
            ("instance", inst.get("instance_id")),
            ("private_ip", (inst.get("network_interfaces") or [{}])[0].get("private_ip_address")),
            ("api", svc.get("api")),
            ("apis", svc.get("apis_observed")),
            ("service", svc.get("service_name")),
            ("buckets", buckets),
            ("affected", list((svc.get("affected_resources") or {}).values())),
            ("ip", rip),
            ("remote_port", svc.get("remote_port")),
            ("direction", svc.get("connection_direction")),
            ("threat_list", svc.get("threat_list_name")),
            ("baseline_multiplier", (svc.get("anomaly") or {}).get("baseline_multiplier")),
            ("msg", f.get("description")),
        ])))
    return out


def conv_portal(doc):
    out = []
    for e in doc["events"]:
        created = e.get("created_object") or {}
        change = e.get("change") or {}
        out.append((e["event_id"], fmt(e["timestamp"], "portal", e["event_id"], [
            ("severity", e.get("severity")),
            ("client_ip", e.get("client_ip")),
            ("user", e.get("authenticated_user")),
            ("method", e.get("method")),
            ("path", e.get("path")),
            ("query", e.get("query")),
            ("status", e.get("status")),
            ("bytes", e.get("response_bytes")),
            ("duration_ms", e.get("duration_ms")),
            ("records", e.get("records_returned")),
            ("session", e.get("session_id")),
            ("auth_method", e.get("auth_method")),
            ("api_key", e.get("api_key_id")),
            ("authz", e.get("authz_decision")),
            ("authz_reason", e.get("authz_reason")),
            ("classification", e.get("data_classification")),
            ("export_job", e.get("export_job_id")),
            ("created", f"{created.get('type')}:{created.get('id')}" if created else None),
            ("created_scopes", created.get("scopes")),
            ("role_added", change.get("role_added")),
            ("target_principal", change.get("target_principal")),
            ("flags", e.get("anomaly_flags")),
            ("host", doc.get("server_host")),
            ("agent", e.get("user_agent")),
        ])))
    return out


def conv_ngfw(doc):
    out = []
    for e in doc["events"]:
        out.append((e["event_id"], fmt(e["timestamp"], "ngfw", e["event_id"], [
            ("log_type", e.get("log_type")),
            ("severity", e.get("severity")),
            ("action", e.get("action")),
            ("rule", e.get("rule_name")),
            ("app", e.get("application")),
            ("proto", e.get("protocol")),
            ("src", f"{e.get('src_ip')}:{e.get('src_port')}"),
            ("src_zone", e.get("src_zone")),
            ("src_country", e.get("src_country")),
            ("dst", f"{e.get('dst_ip')}:{e.get('dst_port')}"),
            ("dst_zone", e.get("dst_zone")),
            ("dst_country", e.get("dst_country")),
            ("dst_asn", e.get("dst_asn")),
            ("bytes_sent", e.get("bytes_sent")),
            ("bytes_received", e.get("bytes_received")),
            ("packets", e.get("packets")),
            ("duration_s", e.get("session_duration_s")),
            ("threat", e.get("threat_name")),
            ("dns_query", e.get("dns_query")),
            ("resolved_ip", e.get("resolved_ip")),
            ("tls_sni", e.get("tls_sni")),
            ("cert_issuer", e.get("certificate_issuer")),
            ("egress_15min", e.get("aggregate_egress_bytes_15min")),
            ("baseline_15min", e.get("baseline_egress_bytes_15min")),
            ("baseline_multiplier", e.get("baseline_multiplier")),
            ("end_reason", e.get("session_end_reason")),
            ("flags", e.get("flags")),
        ])))
    return out


def conv_overmind(doc):
    out = []
    for r in doc["records"]:
        out.append((r["event_id"], fmt(r["timestamp"], "overmind", r["event_id"], [
            ("record", r.get("record_type")),
            ("severity", r.get("severity")),
            ("identity", r.get("identity")),
            ("employee_id", r.get("employee_id")),
            ("department", r.get("department")),
            ("working_hours_utc", r.get("normal_working_hours_utc")),
            ("usual_locations", r.get("usual_work_locations")),
            ("access_review", r.get("privileged_access_review_status")),
            ("private_ip", r.get("private_ip")),
            ("public_nat_ip", r.get("public_nat_ip")),
            ("resolves_to", r.get("resolves_to")),
            ("cloud_resource", r.get("cloud_resource")),
            ("criticality", r.get("criticality")),
            ("role_arn", r.get("role_arn")),
            ("mapped_idp_group", r.get("mapped_idp_group")),
            ("attached_policies", r.get("attached_policies_at_snapshot")),
            ("expected_policies", r.get("expected_policies_in_terraform_state")),
            ("drift", r.get("drift_detected")),
            ("resource", r.get("resource")),
            ("classification", r.get("data_classification")),
            ("data_categories", r.get("data_categories")),
            ("subjects", r.get("approximate_subject_count")),
            ("regulatory", r.get("regulatory_scope")),
            ("breach_notification", r.get("breach_notification_required_if_exfiltrated")),
            ("notification_deadline_h", r.get("notification_deadline_hours")),
            ("seed_resource", r.get("seed_resource")),
            ("reachable_resources", r.get("reachable_resource_count")),
            ("restricted_stores_in_blast_radius", r.get("restricted_data_stores_in_blast_radius")),
            ("cross_account", r.get("cross_account_reachable")),
            ("control", r.get("control")),
            ("expected_state", r.get("expected_state")),
            ("observed_state", r.get("observed_state")),
            ("from_resource", r.get("from_resource")),
            ("unrestricted_egress", r.get("unrestricted_egress")),
            ("changes_detected", r.get("changes_detected")),
            ("changes_approved", r.get("changes_with_approved_change_request")),
            ("change_freeze", r.get("change_freeze_active")),
            ("oncall", r.get("primary_oncall")),
            ("runbooks", r.get("documented_runbooks")),
            ("msg", r.get("drift_description") or r.get("impact_note")
                    or r.get("assessment_note")),
        ])))
    return out


# ---------------------------------------------------------------------------
# Benign background. NOT from the teammate's dataset -- added here so the noise
# filter has realistic false positives to demote. Marked BG- throughout.
# ---------------------------------------------------------------------------
def background():
    okta, portal, ngfw, gd = [], [], [], []

    def o(eid, ts, **kw):
        okta.append((eid, fmt(ts, "okta", eid, list(kw.items()))))

    o("BG-OKTA-01", "2026-07-31T01:02:11.400Z", event="user.session.start", outcome="SUCCESS",
      severity="INFO", user="a.patel@northwind-corp.com", ip="82.14.221.6", country="United Kingdom",
      city="London", risk="LOW", msg="User login to Okta")
    o("BG-OKTA-02", "2026-07-31T01:02:14.902Z", event="user.authentication.verify_factor",
      outcome="SUCCESS", severity="INFO", user="a.patel@northwind-corp.com", ip="82.14.221.6",
      factor="webauthn", msg="Authentication of user via MFA")
    o("BG-OKTA-03", "2026-07-31T02:05:44.118Z", event="user.session.start", outcome="FAILURE",
      reason="INVALID_CREDENTIALS", severity="WARN", user="r.chen@northwind-corp.com",
      ip="82.14.221.9", country="United Kingdom", city="Manchester", attempt=1,
      msg="User login to Okta", note="Single mistyped password, succeeded on retry")
    o("BG-OKTA-04", "2026-07-31T02:05:59.771Z", event="user.session.start", outcome="SUCCESS",
      severity="INFO", user="r.chen@northwind-corp.com", ip="82.14.221.9",
      country="United Kingdom", city="Manchester", msg="User login to Okta")

    def p(eid, ts, **kw):
        portal.append((eid, fmt(ts, "portal", eid, list(kw.items()))))

    for i, minute in enumerate(("01:00:03", "01:30:03", "02:00:03", "02:30:03"), start=1):
        p(f"BG-WEB-{i:02d}", f"2026-07-31T{minute}.100Z", severity="INFO", client_ip="10.42.7.4",
          method="GET", path="/healthz", status=200, bytes=17, duration_ms=2,
          host=WEBAPP, agent="ELB-HealthChecker/2.0")
    p("BG-WEB-05", "2026-07-31T01:03:22.550Z", severity="INFO", client_ip="82.14.221.6",
      user="a.patel@northwind-corp.com", method="GET", path="/dashboard", status=200,
      bytes=48120, duration_ms=210, host=WEBAPP)
    p("BG-WEB-06", "2026-07-31T01:11:07.318Z", severity="INFO", client_ip="82.14.221.6",
      user="a.patel@northwind-corp.com", method="GET", path="/reports/weekly", status=200,
      bytes=182004, duration_ms=880, host=WEBAPP)

    def f(eid, ts, **kw):
        ngfw.append((eid, fmt(ts, "ngfw", eid, list(kw.items()))))

    f("BG-FW-01", "2026-07-31T01:00:00Z", log_type="TRAFFIC", severity="INFORMATIONAL",
      action="allow", rule="Egress-Backup", app="ssl", proto="tcp", src=f"{HOST_PRIV}:44012",
      src_zone="trust", dst="10.42.9.5:443", dst_zone="trust", bytes_sent=41287680,
      bytes_received=8842, packets=30112, end_reason="tcp-fin")
    f("BG-FW-02", "2026-07-31T01:47:19Z", log_type="TRAFFIC", severity="MEDIUM", action="deny",
      rule="Block-Inbound-Mgmt", app="ssh", proto="tcp", src="198.51.100.77:40221",
      src_zone="untrust", src_country="NL", dst=f"{HOST_PUB}:22", dst_zone="dmz",
      bytes_sent=74, bytes_received=0, packets=1, end_reason="policy-deny")
    f("BG-FW-03", "2026-07-31T02:04:52Z", log_type="TRAFFIC", severity="INFORMATIONAL",
      action="allow", rule="Inbound-Web-DMZ", app="ssl", proto="tcp", src="82.14.221.9:60114",
      src_zone="untrust", src_country="GB", dst=f"{HOST_PUB}:443", dst_zone="dmz",
      bytes_sent=7710, bytes_received=52200, packets=88, end_reason="tcp-fin")

    gd.append(("BG-GD-01", fmt("2026-07-31T00:41:12Z", "guardduty", "BG-GD-01", [
        ("type", "Recon:EC2/PortProbeUnprotectedPort"), ("severity", 2.0), ("label", "LOW"),
        ("confidence", 5), ("count", 1), ("instance", "i-0a37fd91c4b8e2705"),
        ("ip", "162.142.125.14"),
        ("msg", "An unprotected port on EC2 instance i-0a37fd91c4b8e2705 is being probed by a "
                "known internet-wide scanning service.")])))
    return okta, portal, ngfw, gd


# ---------------------------------------------------------------------------
# alert queue
# ---------------------------------------------------------------------------
def build_alerts(src):
    """One alert per detection the products would actually raise.

    Alert ids reuse the source event_id so an analyst can trace a queue entry
    back to the exporting product without a lookup table.
    """
    alerts = []
    gd = json.loads((src / "guardduty_findings.json").read_text())
    fw = json.loads((src / "firewall_logs.json").read_text())
    web = json.loads((src / "web_access_logs.json").read_text())
    okta = json.loads((src / "okta_logs.json").read_text())

    for f in gd["findings"]:
        akd = f.get("resource", {}).get("access_key_details") or {}
        inst = f.get("resource", {}).get("instance_details") or {}
        alerts.append({
            "id": f["event_id"], "time": f["timestamp"],
            "severity": f["severity_label"].lower(),
            "title": f["title"].rstrip("."),
            "host": inst.get("instance_id") or akd.get("user_name") or "aws:419277312840",
            "src_ip": ((f.get("service") or {}).get("remote_ip_details") or {}).get("ip_address", "-"),
            "rule": f["type"], "detail": f["description"], "detector": "AWS GuardDuty",
        })

    for e in fw["events"]:
        if e.get("log_type") != "THREAT":
            continue
        alerts.append({
            "id": e["event_id"], "time": e["timestamp"], "severity": e["severity"].lower(),
            "title": e["threat_name"], "host": WEBAPP, "src_ip": e.get("src_ip", "-"),
            "rule": f"NGFW-{e['log_type']}", "detector": "Palo Alto NGFW",
            "detail": (f"{e['threat_name']} on session {e.get('session_id')} "
                       f"from {e.get('src_ip')} to {e.get('dst_ip')}:{e.get('dst_port')}"
                       + (f", {e['bytes_sent']:,} bytes sent" if e.get("bytes_sent") else "")),
        })

    for e in web["events"]:
        if e.get("severity") not in ("HIGH", "CRITICAL"):
            continue
        alerts.append({
            "id": e["event_id"], "time": e["timestamp"], "severity": e["severity"].lower(),
            "title": f"{e['severity'].title()} portal activity: {e['method']} {e['path']}",
            "host": WEBAPP, "src_ip": e.get("client_ip", "-"),
            "rule": "PORTAL-ANOMALY", "detector": "Northwind Admin Portal",
            "detail": (f"{e['method']} {e['path']} returned {e['status']}, "
                       f"{e.get('response_bytes', 0):,} bytes"
                       + (f", {e['records_returned']:,} records" if e.get("records_returned") else "")
                       + (f" [{', '.join(e['anomaly_flags'])}]" if e.get("anomaly_flags") else "")),
        })

    for e in okta["events"]:
        if e.get("severity") != "HIGH":
            continue
        alerts.append({
            "id": e["event_id"], "time": e["timestamp"], "severity": "high",
            "title": e["display_message"],
            "host": "northwind-corp.okta.com",
            "src_ip": (e.get("client") or {}).get("ip_address", "-"),
            "rule": e["event_type"], "detector": "Okta",
            "detail": (e.get("note") or e["display_message"])
                      + f" (actor {(e.get('actor') or {}).get('alternate_id')})",
        })

    # Background noise alerts -- see the module docstring; these are ours.
    alerts += [
        {"id": "BG-GD-01", "time": "2026-07-31T00:41:12Z", "severity": "low",
         "title": "Unprotected port probed on EC2 instance", "host": "i-0a37fd91c4b8e2705",
         "src_ip": "162.142.125.14", "rule": "Recon:EC2/PortProbeUnprotectedPort",
         "detector": "AWS GuardDuty",
         "detail": "Known internet-wide scanning service probing an exposed port."},
        {"id": "BG-FW-02", "time": "2026-07-31T01:47:19Z", "severity": "medium",
         "title": "Blocked inbound SSH from external host", "host": WEBAPP,
         "src_ip": "198.51.100.77", "rule": "NGFW-TRAFFIC", "detector": "Palo Alto NGFW",
         "detail": "Single TCP/22 attempt denied by Block-Inbound-Mgmt; no follow-up."},
        {"id": "BG-OKTA-03", "time": "2026-07-31T02:05:44.118Z", "severity": "low",
         "title": "Failed Okta login", "host": "northwind-corp.okta.com",
         "src_ip": "82.14.221.9", "rule": "user.session.start", "detector": "Okta",
         "detail": "One INVALID_CREDENTIALS failure for r.chen from the Manchester office, "
                   "followed by a successful login 15 seconds later."},
        {"id": "BG-FW-01", "time": "2026-07-31T01:00:00Z", "severity": "low",
         "title": "Scheduled backup egress volume", "host": WEBAPP, "src_ip": HOST_PRIV,
         "rule": "NGFW-TRAFFIC", "detector": "Palo Alto NGFW",
         "detail": "41 MB to the internal backup target 10.42.9.5 at the usual 01:00 slot."},
        {"id": "BG-WEB-06", "time": "2026-07-31T01:11:07.318Z", "severity": "low",
         "title": "Report download from admin portal", "host": WEBAPP, "src_ip": "82.14.221.6",
         "rule": "PORTAL-ANOMALY", "detector": "Northwind Admin Portal",
         "detail": "a.patel downloaded /reports/weekly (182 KB) during working hours."},
    ]

    alerts.sort(key=lambda a: a["time"])
    return alerts


def main():
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_SRC
    if not src.exists():
        sys.exit(f"source dataset not found: {src}")

    bg_okta, bg_portal, bg_ngfw, bg_gd = background()
    files = {
        "okta.log": conv_okta(json.loads((src / "okta_logs.json").read_text())) + bg_okta,
        "guardduty.log": conv_guardduty(json.loads((src / "guardduty_findings.json").read_text())) + bg_gd,
        "portal_access.log": conv_portal(json.loads((src / "web_access_logs.json").read_text())) + bg_portal,
        "ngfw.log": conv_ngfw(json.loads((src / "firewall_logs.json").read_text())) + bg_ngfw,
        "asset_context.log": conv_overmind(json.loads((src / "overmind_context.json").read_text())),
    }

    OUT.mkdir(parents=True, exist_ok=True)
    provenance = {}
    for name, records in files.items():
        records.sort(key=lambda r: ts_key(r[1]))
        (OUT / name).write_text("\n".join(line for _, line in records) + "\n", encoding="utf-8")
        for n, (eid, _) in enumerate(records, start=1):
            provenance[eid] = {"file": name, "line": n,
                               "origin": "background-added-by-converter" if eid.startswith("BG-")
                                         else "teammate-dataset"}
        print(f"  {name:>20}  {len(records)} lines")

    alerts = build_alerts(src)
    (OUT / "alerts.json").write_text(json.dumps(alerts, indent=2) + "\n", encoding="utf-8")
    (OUT / "provenance.json").write_text(json.dumps({
        "incident_id": "INC-2026-0731-001",
        "converted_from": str(src),
        "note": "event_id -> converted file and line. BG- ids are benign background added "
                "by convert_northwind.py; everything else is the teammate's dataset.",
        "events": provenance,
    }, indent=2) + "\n", encoding="utf-8")

    # Pristine copy for feed_live.py to replay from; never written to at runtime.
    full = OUT / "_full"
    full.mkdir(exist_ok=True)
    for name in list(files) + ["alerts.json"]:
        (full / name).write_text((OUT / name).read_text(encoding="utf-8"), encoding="utf-8")

    real = sum(1 for e in provenance if not e.startswith("BG-"))
    print(f"  {'alerts.json':>20}  {len(alerts)} alerts")
    print(f"\n  {real} events from the dataset, "
          f"{len(provenance) - real} benign background events added")
    print(f"  written to {OUT}")


if __name__ == "__main__":
    main()
