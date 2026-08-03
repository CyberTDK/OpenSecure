"""The model is a stateless text function: string in, string out.

It cannot run code and it cannot see the log files. It emits JSON describing
what it wants done; agent.py runs it. Everything here is either (a) an HTTP
call to an OpenAI-compatible endpoint or (b) the offline scripted stand-in.

Scripted mode exists so the whole pipeline -- loop, timeline, hallucination
filter, cache, UI -- can be built and demoed with no GPU attached. It is
labelled everywhere it is used; nothing pretends a scripted run is a model run.
"""
import json
import re
import urllib.error
import urllib.request

import config

RAW_LOG = []          # every raw completion, in order, for debugging


def _http_chat(messages, max_tokens, temperature, stop=None) -> str:
    payload = {
        "model": config.MODEL_NAME,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if stop:
        payload["stop"] = stop
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        f"{config.MODEL_URL}/chat/completions",
        data=body,
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {config.MODEL_API_KEY}"},
    )
    with urllib.request.urlopen(req, timeout=config.MODEL_TIMEOUT) as resp:
        payload = json.loads(resp.read())
    return payload["choices"][0]["message"]["content"]


def call_model(prompt: str, task: str = "agent", system: str = "") -> str:
    """One completion. Always logs the raw output before anyone parses it."""
    if config.is_scripted():
        raw = scripted_response(prompt, task)
        provider = "scripted"
    else:
        messages = ([{"role": "system", "content": system}] if system else [])
        messages.append({"role": "user", "content": prompt})
        budget = config.MAX_TOKENS_BY_TASK.get(task, config.MODEL_MAX_TOKENS)
        try:
            # A stop sequence is worth it on agent steps, where the model tends
            # to keep talking after the JSON. On report/triage the output is long
            # and being cut short is the worse failure, so let it run.
            raw = _http_chat(messages, budget, config.MODEL_TEMPERATURE,
                             stop=["\n\n\n"] if task == "agent" else None)
            provider = config.MODEL_NAME
        except (urllib.error.URLError, urllib.error.HTTPError, KeyError, TimeoutError) as e:
            print(f"  !! model endpoint failed ({type(e).__name__}: {e}) -- "
                  f"falling back to scripted response for this call")
            raw = scripted_response(prompt, task)
            provider = "scripted-fallback"
    RAW_LOG.append({"task": task, "provider": provider, "raw": raw})
    print(f"  <- raw model output [{provider}/{task}]: {raw[:400]}"
          + ("..." if len(raw) > 400 else ""))
    return raw


# ---------------------------------------------------------------------------
# Parsing. Getting valid JSON out of an open model is the whole ballgame, so
# this is deliberately paranoid.
# ---------------------------------------------------------------------------
_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)


def extract_json(raw: str):
    """Best-effort JSON object/array out of whatever the model said."""
    if raw is None:
        return None
    text = raw.strip()

    fenced = _FENCE_RE.search(text)
    if fenced:
        text = fenced.group(1).strip()

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # Scan for the first balanced {...} or [...] and try that.
    for opener, closer in (("{", "}"), ("[", "]")):
        start = text.find(opener)
        if start == -1:
            continue
        depth, in_str, esc = 0, False, False
        for i in range(start, len(text)):
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == opener:
                depth += 1
            elif ch == closer:
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(text[start:i + 1])
                    except json.JSONDecodeError:
                        break
    return None


STRICTER = ("\n\nYour previous reply could not be parsed. Reply with ONLY the "
            "JSON object. No code fences, no preamble, no explanation.")


def call_json(prompt: str, task: str = "agent", system: str = ""):
    """One completion parsed as JSON, with a single stricter retry."""
    raw = call_model(prompt, task=task, system=system)
    parsed = extract_json(raw)
    if parsed is not None:
        return parsed, raw
    print("  !! JSON parse failed -- retrying once with a stricter instruction")
    raw2 = call_model(prompt + STRICTER, task=task, system=system)
    return extract_json(raw2), raw2


# ---------------------------------------------------------------------------
# Offline scripted stand-in
# ---------------------------------------------------------------------------
def _seen(prompt, needle):
    return needle.lower() in prompt.lower()


def _external_ip(prompt: str) -> str:
    """The most interesting IP in the alert: prefer a routable one over RFC1918."""
    head = prompt.split("You have taken", 1)[0]
    ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", head)
    for ip in ips:
        if not (ip.startswith(("10.", "192.168.", "127.")) or
                re.match(r"172\.(1[6-9]|2\d|3[01])\.", ip)):
            return ip
    return ips[0] if ips else "203.0.113.66"


def _call_sig(tool: str, args: dict) -> str:
    """Same rendering agent.build_prompt uses, so we can spot our own past calls."""
    return f"{tool}(" + ", ".join(f"{k}={v!r}" for k, v in args.items()) + ")"


NORTHWIND_PLAN = [
    ("query_guardduty", {"min_severity": 7},
     "Start with the cloud detections above severity 7 to see which principal is involved "
     "and what it did in AWS."),
    ("query_okta", {"user": "j.morris@northwind-corp.com"},
     "Every high finding names the same principal, jordan.morris. Go back to the identity "
     "provider to find out how that account was taken over in the first place."),
    ("query_portal_logs", {"user": "j.morris@northwind-corp.com"},
     "The same identity signed into the admin portal at 02:21. Check what it actually did "
     "inside the application, not just in the AWS control plane."),
    ("query_ngfw", {"ip": "45.133.192.87", "min_bytes_sent": 100000000},
     "Two bulk exports were served. Confirm at the perimeter whether that volume actually "
     "left the network and where it went."),
    ("query_asset_context", {"record": "iam_role_context"},
     "The role gained AdministratorAccess mid-incident. Pull the infrastructure context to "
     "see whether that policy is expected or configuration drift."),
    ("query_asset_context", {"record": "data_asset_classification"},
     "Quantify the impact: what is actually in the buckets that were read, and does this "
     "trigger a regulatory notification?"),
]


def _scripted_northwind_step(prompt: str) -> str:
    for tool, args, reasoning in NORTHWIND_PLAN:
        if _call_sig(tool, args) not in prompt:
            return json.dumps({"tool": tool, "args": args, "reasoning": reasoning})
    return json.dumps({
        "tool": "finish",
        "args": {"verdict":
                 "Confirmed identity compromise with data theft. The account "
                 "j.morris@northwind-corp.com was authenticated from 45.133.192.87 in Minsk, "
                 "Belarus at 02:14:02 with a valid password on a new device. Six unanswered "
                 "Okta push prompts were followed by an SMS fallback that succeeded -- MFA "
                 "fatigue, not a compromise of the phone. The attacker then deactivated Okta "
                 "Verify, reset all factors, changed the recovery phone and email, added "
                 "themselves to AWS-Role-Admin, and used SAML SSO into AWS. In the account they "
                 "attached AdministratorAccess to NorthwindOktaSSO-Engineering, created a "
                 "persistent access key on svc-backup-agent, read 11 Secrets Manager secrets, "
                 "and pulled 2,417 objects from northwind-crm-exports-prod at 214x baseline. "
                 "Through the admin portal they exported 4,183,902 customer records with "
                 "include_pii=true and the 2025-2026 payroll archive, minted a never-expiring "
                 "API key, and tried to delete the audit log. CloudTrail logging was stopped at "
                 "02:24:12. 3.48 GB left webapp-prod-02 for 45.133.192.87:8443 in the 15-minute "
                 "window, 84x baseline. Total dwell time 15 minutes."},
        "reasoning": "Initial access, escalation, collection, defence evasion and exfiltration "
                     "are all evidenced across five sources with no gaps."})


def _scripted_agent_step(prompt: str) -> str:
    """Pick the next pivot based on which calls have already been made.

    Keyed off the calls in the transcript rather than their results -- a query
    that legitimately returns nothing must still advance the investigation.
    """
    if config.DATASET == "northwind":
        return _scripted_northwind_step(prompt)

    ip = _external_ip(prompt)

    if "EGRESS-VOLUME-ANOMALY" in prompt.split("You have taken", 1)[0]:
        # Alert fired on the data leaving. Walk the chain backwards.
        plan = [
            ("query_firewall", {"host": "db-01", "start": "02:00:00"},
             "Start at the flow that alerted. Pull db-01's firewall activity around the "
             "transfer to see the destination and what else the host was talking to."),
            ("query_auth_logs", {"host": "db-01", "start": "02:00:00"},
             "2.75 GiB left db-01 at 02:31. Find out who was logged into that host in the "
             "half hour before, and where they came from."),
            ("query_web_logs", {"src_ip": ip},
             f"The SSH session into db-01 came from web-01, and the egress destination {ip} is "
             "external. Check what that address was doing against the public web server."),
            ("query_auth_logs", {"user": "svc_deploy"},
             "svc_deploy is the account that ran mysqldump on db-01 and whose key the web shell "
             "read. Follow it across every host to bound the blast radius."),
        ]
    else:
        # Alert fired on the intrusion. Walk the chain forwards.
        plan = [
            ("query_web_logs", {"src_ip": ip},
             f"Start at the alerting source. Pull everything {ip} did to web-01 to find the "
             "entry point and whether the shell interaction succeeded."),
            ("query_auth_logs", {"host": "web-01", "start": "02:15:00"},
             "The web shell ran commands as the web user and read /etc/shadow and an SSH "
             "private key. Check web-01 auth.log for privilege escalation attempts."),
            ("query_auth_logs", {"user": "svc_deploy", "start": "02:20:00"},
             "The shell read /home/svc_deploy/.ssh/id_rsa. Follow that account across every "
             "host to see if the stolen key was used to move laterally."),
            ("query_firewall", {"host": "db-01", "start": "02:20:00"},
             "svc_deploy logged into db-01 from 10.0.1.10 and dumped all databases. Check "
             "db-01's firewall flows for the data leaving."),
            ("query_firewall", {"ip": ip},
             f"Confirm whether the exfil destination is the same {ip} that served the payload "
             "-- that closes the loop from initial access to exfiltration."),
        ]

    for tool, args, reasoning in plan:
        if _call_sig(tool, args) not in prompt:
            return json.dumps({"tool": tool, "args": args, "reasoning": reasoning})

    return json.dumps({
        "tool": "finish",
        "args": {"verdict":
                 f"Confirmed compromise. {ip} uploaded a web shell to /uploads/status.php via "
                 "/portal/upload.php on web-01 at 02:17:33, executed commands through it, read "
                 "/etc/shadow and svc_deploy's SSH private key, used that key to log into db-01 "
                 "at 02:24:51, dumped all databases as root, and exfiltrated 2.75 GiB from db-01 "
                 f"back to {ip}:443 at 02:31:07. Initial access and exfiltration share the same "
                 "external IP. web-01 and db-01 are both compromised; svc_deploy's key is burned."},
        "reasoning": "The chain is complete from initial access through exfiltration with no gaps."})


_TRIAGE_RULES = [
    ("WEB-SHELL-CMD-PARAM", "investigate",
     "Command execution parameter on a file under an upload directory, immediately after a "
     "successful POST from the same IP. No benign explanation for cmd= here."),
    ("EGRESS-VOLUME-ANOMALY-DB", "investigate",
     "2.75 GiB to an external address is ~90x baseline and the destination is not a known "
     "backup target. Overlaps the web-01 alert in time."),
    ("SCANNER-SIGNATURE-ZGRAB", "likely_noise",
     "Internet-wide scanner hitting non-existent paths; every request 404'd and nothing followed."),
    ("SUDO-ROOT-COMMAND", "likely_noise",
     "Scheduled nightly backup running its usual script at its usual time."),
    ("SSH-INTERACTIVE-LOGIN", "likely_noise",
     "Key-based login by a named admin from the jump host during a change window."),
    ("BOT-USER-AGENT", "likely_noise", "Verified crawler fetching public files."),
    ("FW-DENY-INBOUND", "likely_noise", "Blocked at the perimeter; single attempt, no follow-up."),
    ("SSH-BRUTE-FORCE", "likely_noise",
     "Two failures for invalid users from a scanner; password auth is disabled on this host."),
    ("ROOT-SESSION-OPENED", "likely_noise", "Hourly root cron, present every hour in the log."),
    ("AUTH-RATE", "likely_noise", "Single successful login from the corporate VPN range."),
]


_BG_REASONS = {
    "BG-GD-01": "Known internet-wide scanning service probing an exposed port; no follow-on "
                "activity from that address anywhere in the estate.",
    "BG-FW-02": "Single inbound SSH attempt already dropped by Block-Inbound-Mgmt, from an "
                "address unrelated to any other alert.",
    "BG-OKTA-03": "One mistyped password from the Manchester office followed by a clean login "
                  "15 seconds later, from the user's usual location.",
    "BG-FW-01": "Scheduled 01:00 backup to the internal target 10.42.9.5, matching the "
                "documented nightly volume.",
    "BG-WEB-06": "Routine report download by a.patel during working hours, three orders of "
                 "magnitude below the bulk exports in this queue.",
}


def _triage_northwind(alerts):
    out = []
    incident = [a for a in alerts if not str(a.get("id", "")).startswith("BG-")]
    for alert in alerts:
        aid = str(alert.get("id", ""))
        if aid.startswith("BG-"):
            out.append({"id": aid, "bucket": "likely_noise",
                        "reason": _BG_REASONS.get(aid, "Isolated benign event with a routine "
                                                       "explanation and no correlation.")})
            continue
        ip = alert.get("src_ip", "")
        peers = sum(1 for a in incident if a.get("src_ip") == ip) - 1
        if peers > 0:
            reason = (f"Shares source {ip} with {peers} other alerts inside the 02:14-02:29 "
                      "window across Okta, AWS, the portal and the firewall. Correlated, "
                      "not isolated.")
        else:
            reason = ("Falls inside the same 15-minute window as the rest of this cluster and "
                      "involves the same identity or host.")
        out.append({"id": aid, "bucket": "investigate", "reason": reason})
    return json.dumps(out, indent=2)


def _scripted_triage(prompt: str) -> str:
    # Pull the alert array out of the prompt body, not the example schema.
    body = prompt.split("\nALERTS\n", 1)[-1].split("\nReturn ONLY", 1)[0]
    alerts = extract_json(body) or []
    if config.DATASET == "northwind":
        return _triage_northwind(alerts if isinstance(alerts, list) else [])
    out = []
    for alert in alerts if isinstance(alerts, list) else []:
        rule = alert.get("rule", "")
        host = alert.get("host", "")
        bucket, reason = "likely_noise", "No corroborating activity around this event."
        for key, b, r in _TRIAGE_RULES:
            if key == "EGRESS-VOLUME-ANOMALY-DB":
                if rule == "EGRESS-VOLUME-ANOMALY" and host == "db-01" and "203.0.113.66" in str(alert):
                    bucket, reason = b, r
                    break
                continue
            if key == rule:
                bucket, reason = b, r
                break
        else:
            if rule == "EGRESS-VOLUME-ANOMALY":
                bucket, reason = ("likely_noise",
                                  "Destination is the internal backup target on the usual schedule.")
        out.append({"id": alert.get("id"), "bucket": bucket, "reason": reason})
    return json.dumps(out, indent=2)


# Signatures used only by the scripted report builder to turn the transcript it
# was given into timeline entries. Real models do this from the prompt instead.
_EVENT_RULES = [
    ("POST /portal/upload.php", "Web shell uploaded through the portal upload endpoint (HTTP 200)", "T1190"),
    ("status.php?cmd=id", "First web shell command executed: id", "T1505.003"),
    ("cmd=cat%20/etc/shadow", "Password hash file /etc/shadow read through the web shell", "T1003"),
    ("cmd=cat%20/home/svc_deploy/.ssh/id_rsa", "svc_deploy SSH private key stolen via the web shell", "T1003"),
    ("svc_deploy@10.0.2.20%20mysqldump", "Web shell invoked mysqldump on db-01 through the SSH session", "T1059"),
    ("cmd=ssh", "Web shell reached out to db-01 over SSH as svc_deploy", "T1021"),
    ("su: FAILED SU", "Failed privilege escalation attempt by the web user www-data", "T1059"),
    ("Accepted publickey for svc_deploy from 10.0.1.10", "SSH login to db-01 as svc_deploy from web-01 using the stolen key", "T1021"),
    ("mysqldump --all-databases", "Full database dump taken as root on db-01", "T1059"),
    ("DST=203.0.113.66 DPT=443 BYTES=2952790016", "2.75 GiB exfiltrated from db-01 to the attacker IP", "T1041"),
]


# Northwind rules key on the original event_id, which every converted line carries.
_NORTHWIND_RULES = [
    ("OKTA-0001", "Password login from Minsk, Belarus on a new device -- Okta flagged NEW_GEO, NEW_DEVICE, HIGH risk", "T1078.004"),
    ("OKTA-0002", "Sixth unanswered Okta Verify push in 8 seconds: MFA fatigue", "T1621"),
    ("OKTA-0003", "SMS fallback factor accepted after the push prompts went unanswered", "T1621"),
    ("OKTA-0004", "Sign-on policy allowed the session; no geographic restriction was enforced", "T1078.004"),
    ("OKTA-0005", "Okta Verify push factor deactivated from the attacker's session", "T1556.006"),
    ("OKTA-0006", "All MFA factors reset, locking the legitimate user out of their own account", "T1556.006"),
    ("OKTA-0007", "Recovery phone and secondary email changed to attacker-controlled values", "T1098"),
    ("OKTA-0008", "SAML SSO into AWS Account Federation as NorthwindOktaSSO-Engineering", "T1078.004"),
    ("OKTA-0009", "Self-added to the AWS-Role-Admin group, which maps to an elevated SAML role", "T1098.003"),
    ("OKTA-0010", "OIDC SSO into the Northwind Admin Portal with portal.admin scope", "T1078.004"),
    ("GD-0001", "GetCallerIdentity called from an IP on the Northwind threat list", "T1078.004"),
    ("GD-0002", "14 IAM and Organizations discovery APIs called in 40 seconds", "T1087.004"),
    ("GD-0003", "AdministratorAccess attached to the SSO role -- privilege escalation", "T1098.003"),
    ("GD-0004", "Persistent access key created on the dormant svc-backup-agent user", "T1098.001"),
    ("GD-0005", "S3 Block Public Access disabled on northwind-crm-exports-prod", "T1580"),
    ("GD-0006", "ListObjectsV2 across 6 production buckets by a principal with no S3 history", "T1619"),
    ("GD-0007", "2,417 GetObject calls on the CRM bucket in 96 seconds, 214x baseline", "T1530"),
    ("GD-0008", "CloudTrail logging stopped on the organisation audit trail", "T1562.008"),
    ("GD-0009", "11 Secrets Manager secrets read, including database credentials", "T1555.006"),
    ("GD-0010", "EC2 instance beaconing to a command and control host on port 8443", "T1071.001"),
    ("WEB-0003", "First /admin request denied: the session lacked portal.admin.write", "T1078.004"),
    ("WEB-0004", "/admin/users returned 500 records after the token was refreshed with admin scope", "T1087.004"),
    ("WEB-0005", "1.48 GB export of 4,183,902 customer records with include_pii=true", "T1213"),
    ("WEB-0006", "Never-expiring API key minted with read:all and export:all scopes", "T1098.001"),
    ("WEB-0007", "Attempt to delete the audit log, refused by immutable audit policy", "T1562.008"),
    ("WEB-0008", "318 MB payroll archive exported for 2025-2026", "T1213"),
    ("WEB-0009", "Customer API paged with the new API key, outside the browser session", "T1213"),
    ("WEB-0010", "portal_superadmin granted to the svc_reporting service principal", "T1098.003"),
    ("FW-0006", "DNS lookup for a newly registered domain resolving to the attacker IP", "T1071.004"),
    ("FW-0009", "144 MB uploaded to 45.133.192.87:8443 over TLS", "T1041"),
    ("FW-0011", "432 MB uploaded to the same host, asymmetric upload ratio flagged", "T1041"),
    ("FW-0012", "Self-signed TLS certificate to a known bad ASN on the egress path", "T1071.001"),
    ("FW-0013", "934 MB uploaded in 61 seconds to 45.133.192.87:8443", "T1041"),
    ("FW-0014", "1.97 GB egress in 43 seconds -- 3.48 GB total, 84x the 15-minute baseline", "T1041"),
    ("OVM-0003", "Infrastructure context: AdministratorAccess on this role is drift, absent from Terraform", "T1098.003"),
    ("OVM-0004", "Impact: the CRM bucket holds 4,183,902 subjects under UK and EU GDPR", "T1530"),
    ("OVM-0007", "Control state: the CloudTrail org trail is disabled against an expected LOGGING_ENABLED", "T1562.008"),
]

_NORTHWIND_HOSTS = {
    "okta": "northwind-corp.okta.com",
    "guardduty": "aws:419277312840",
    "portal": "webapp-prod-02",
    "ngfw": "fw-lon-edge-01",
    "overmind": "northwind-corp",
}


def _scripted_report(prompt: str) -> str:
    """Build the timeline out of lines actually present in the transcript."""
    cited = re.findall(r"^\s*(\w[\w.]*\.log):(\d+):\s(.*)$", prompt, re.M)
    if config.DATASET == "northwind":
        return _scripted_northwind_report(cited)
    entries = []
    for source, line, raw in cited:
        for needle, event, mitre in _EVENT_RULES:
            if needle in raw and not any(e["raw"] == raw for e in entries):
                entries.append({
                    "time": _time_of(raw),
                    "host": _host_of(source, raw),
                    "event": event,
                    "mitre_id": mitre,
                    "source": source,
                    "line": int(line),
                    "raw": raw,
                })
                break
    entries.sort(key=lambda e: e["time"])
    return json.dumps({
        "timeline": entries,
        "summary": (
            "An external host at 203.0.113.66 compromised the public web server web-01 and used "
            "it as a stepping stone to the database server db-01, ending in a bulk data theft.\n\n"
            "Initial access: after five minutes of probing for common paths, the attacker POSTed "
            "to /portal/upload.php at 02:17:33 and planted a web shell at /uploads/status.php. "
            "The upload endpoint accepted an executable PHP file, which is the root cause.\n\n"
            "Execution and credential access: from 02:17:58 the attacker ran commands through the "
            "shell as www-data -- id, whoami, uname -- then read /etc/shadow and, at 02:22:04, "
            "svc_deploy's SSH private key. An attempt to escalate to root on web-01 failed.\n\n"
            "Lateral movement: the stolen key worked. At 02:24:51 svc_deploy authenticated to "
            "db-01 from web-01 (10.0.1.10) and immediately ran mysqldump --all-databases as root, "
            "writing the dump to /tmp/.cache and compressing it.\n\n"
            "Exfiltration: at 02:31:07 db-01 sent 2.75 GiB to 203.0.113.66 on port 443 -- the same "
            "address that served the payload 14 minutes earlier. Total dwell time from first probe "
            "to completed theft was 17 minutes.\n\n"
            "Both hosts should be treated as compromised and svc_deploy's key as burned."),
        "reasoning": (
            "The alert only showed cmd= parameters on web-01. Pulling every request from "
            "203.0.113.66 revealed the preceding POST that created the shell, which established "
            "initial access. The shell reading an SSH private key was the pivot signal: following "
            "svc_deploy across hosts rather than staying on web-01 surfaced the db-01 login from "
            "web-01's address, tying the two hosts together. The firewall query then showed the "
            "egress destination equals the initial-access source, which is what upgrades this from "
            "two separate alerts to one intrusion with confirmed data loss."),
        "verdict": "true_positive",
        "severity": "critical",
        "recommendations": [
            "Isolate web-01 and db-01 at the network layer; preserve disk and memory first.",
            "Revoke svc_deploy's SSH key everywhere and rotate every credential in the dump.",
            "Block 203.0.113.66 at the perimeter and hunt for the same IP in other log sources.",
            "Remove /uploads/status.php and fix /portal/upload.php to reject executable content.",
            "Treat all database contents as disclosed and start breach-notification review.",
        ],
    }, indent=2)


def _scripted_northwind_report(cited) -> str:
    entries = []
    for source, line, raw in cited:
        parts = raw.split(" ", 3)
        product = parts[1] if len(parts) > 2 else ""
        event_id = parts[2] if len(parts) > 2 else ""
        for needle, event, mitre in _NORTHWIND_RULES:
            if needle == event_id and not any(e["raw"] == raw for e in entries):
                entries.append({
                    "time": _time_of(raw),
                    "host": _NORTHWIND_HOSTS.get(product, product or "northwind-corp"),
                    "event": event, "mitre_id": mitre,
                    "source": source, "line": int(line), "raw": raw,
                })
                break
    entries.sort(key=lambda e: e["time"])
    return json.dumps({
        "timeline": entries,
        "summary": (
            "A valid Northwind identity was taken over from Belarus and used to escalate into "
            "AWS and the admin portal, ending in the theft of 4.18 million customer records and "
            "the payroll archive. Fifteen minutes, end to end.\n\n"
            "Initial access: at 02:14:02 j.morris@northwind-corp.com authenticated from "
            "45.133.192.87 in Minsk with a correct password on an unrecognised device. Okta "
            "scored the login HIGH risk for new device, new geo and anomalous location, and let "
            "it through -- the global session policy has no geographic enforcement configured.\n\n"
            "MFA bypass: six Okta Verify pushes went unanswered in eight seconds, then an SMS "
            "fallback succeeded. This is MFA fatigue, not a compromised phone. The attacker then "
            "deactivated Okta Verify, reset every factor, and changed the recovery phone and "
            "secondary email to addresses they control, locking the real user out.\n\n"
            "Privilege escalation: they added themselves to AWS-Role-Admin, took SAML SSO into "
            "AWS, and attached the AdministratorAccess managed policy to "
            "NorthwindOktaSSO-Engineering. Overmind shows that policy is configuration drift -- "
            "it is not in the Terraform definition. They also created a permanent access key on "
            "the dormant svc-backup-agent user and read 11 Secrets Manager secrets.\n\n"
            "Collection: 2,417 GetObject calls hit northwind-crm-exports-prod at 214x baseline. "
            "Through the portal they exported 4,183,902 customer records with include_pii=true "
            "and the 2025-2026 payroll archive, minted a never-expiring API key with "
            "read:all/export:all, and granted portal_superadmin to svc_reporting.\n\n"
            "Defence evasion: CloudTrail logging was stopped at 02:24:12, so cloud visibility "
            "degrades from that point. An attempt to delete the portal audit log was refused by "
            "the immutable audit policy, which is why the portal half of this timeline survives.\n\n"
            "Exfiltration: 3.48 GB left webapp-prod-02 for 45.133.192.87:8443 over four TLS "
            "sessions, 84x the 15-minute baseline, to the same address the login came from. The "
            "destination resolves from a newly registered domain and presents a self-signed "
            "certificate.\n\n"
            "The CRM bucket holds 4,183,902 data subjects in scope for UK and EU GDPR, so the "
            "72-hour breach notification clock started at 02:23:47."),
        "reasoning": (
            "The GuardDuty findings all named one principal, which turned the question from "
            "'what happened in AWS' into 'how was this identity taken over'. Going back to Okta "
            "produced the answer the cloud logs could not: the password was valid and the MFA "
            "was worn down rather than broken, which rules out a stolen session token and means "
            "the credential itself is compromised. Following the same identity into the portal "
            "showed the actual data loss -- AWS only showed object reads, while the portal shows "
            "4.18 million records leaving with include_pii=true. The firewall then tied the "
            "exfiltration destination back to the initial-access source IP. Overmind turned "
            "'a policy was attached' into 'this is drift outside the IaC definition during a "
            "change freeze', and put a subject count and a regulatory deadline on the loss."),
        "verdict": "true_positive",
        "severity": "critical",
        "recommendations": [
            "Suspend j.morris@northwind-corp.com, revoke all Okta sessions, and re-enrol MFA in "
            "person -- the recovery phone and email are attacker-controlled.",
            "Detach AdministratorAccess from NorthwindOktaSSO-Engineering and revert to the "
            "Terraform baseline; runbook RB-007 covers this.",
            "Delete the access key on svc-backup-agent, revoke API key ak_3Bz9Qw1Ldn, and remove "
            "portal_superadmin from svc_reporting.",
            "Rotate all 11 secrets read from Secrets Manager and every credential they protect.",
            "Re-enable the CloudTrail organisation trail and treat 02:24:12 onward as a "
            "visibility gap when scoping.",
            "Block 45.133.192.87 and sync-node-eu4.cdn-metrics.net at the perimeter; restrict "
            "the Egress-Any-Allow rule that permitted 8443 outbound.",
            "Notify the DPO: 4,183,902 UK/EU GDPR subjects, 72-hour clock started 02:23:47.",
            "Configure the Okta global session policy geographic restriction that OVM-0008 shows "
            "was never enabled.",
        ],
    }, indent=2)


def _host_of(source: str, raw: str) -> str:
    """The host the event happened ON -- not every host mentioned in the line."""
    if source == "web_access.log":
        return "web-01"
    m = re.search(r"^\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2} (\S+) ", raw)
    if m:
        return m.group(1)
    m = re.search(r"HOST=(\S+)", raw)
    return m.group(1) if m else "web-01"


def _time_of(raw: str) -> str:
    for pattern in (r"\[\d{2}/\w{3}/\d{4}:(\d{2}:\d{2}:\d{2})",
                    r"^\w{3}\s+\d{1,2} (\d{2}:\d{2}:\d{2})",
                    r"^\d{4}-\d{2}-\d{2}T(\d{2}:\d{2}:\d{2})"):
        m = re.search(pattern, raw)
        if m:
            return m.group(1)
    return "00:00:00"


def scripted_response(prompt: str, task: str) -> str:
    if task == "triage":
        return _scripted_triage(prompt)
    if task == "report":
        return _scripted_report(prompt)
    return _scripted_agent_step(prompt)


if __name__ == "__main__":
    print("mode:", "scripted" if config.is_scripted() else config.MODEL_URL)
    out, _ = call_json('Alert: {"src_ip": "203.0.113.66"}\nWhat is your first tool call?')
    print("\nparsed:", json.dumps(out, indent=2))
