"""Generates the demo log corpus: one clean web-compromise scenario buried in
benign traffic, plus the alert queue.

Deterministic — no randomness — so line numbers stay stable across runs and the
cached demo run never goes out of sync with the files it cites.

Scenario (2026-07-31):
  203.0.113.66 scans web-01, uploads a webshell to /uploads/status.php, runs
  commands through it, reads /etc/shadow, pivots over SSH as svc_deploy to
  db-01, dumps the databases, and exfiltrates 2.8 GB back to 203.0.113.66 --
  the same IP that served the payload.
"""
import json
from datetime import datetime

from config import DATA_DIR

DAY = "31/Jul/2026"
MON = "Jul 31"
ISO_DAY = "2026-07-31"

ATTACKER = "203.0.113.66"
WEB_HOST_IP = "10.0.1.10"
DB_HOST_IP = "10.0.2.20"

UA_ATTACK = "python-requests/2.31.0"
UA_CHROME = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")
UA_BOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
UA_CURL = "curl/8.4.0"
UA_ZGRAB = "Mozilla/5.0 zgrab/0.x"


def w(t, ip, req, status, size, ua):
    """One nginx combined-format access line, keyed by time for sorting."""
    return (t, f'{ip} - - [{DAY}:{t} +0000] "{req}" {status} {size} "-" "{ua}"')


def a(t, host, msg):
    return (t, f"{MON} {t} {host} {msg}")


def f(t, **kv):
    fields = " ".join(f"{k}={v}" for k, v in kv.items())
    return (t, f"{ISO_DAY}T{t}Z fw-edge {fields}")


# --------------------------------------------------------------------------
# web_access.log
# --------------------------------------------------------------------------
WEB = [
    # --- ordinary overnight traffic ---
    w("00:03:11", "10.0.5.9", "GET /health HTTP/1.1", 200, 2, UA_CURL),
    w("00:18:44", "192.0.2.15", "GET /portal/login HTTP/1.1", 200, 4821, UA_CHROME),
    w("00:19:02", "192.0.2.15", "POST /portal/login HTTP/1.1", 302, 0, UA_CHROME),
    w("00:33:11", "10.0.5.9", "GET /health HTTP/1.1", 200, 2, UA_CURL),
    w("00:51:27", "66.249.66.1", "GET /robots.txt HTTP/1.1", 200, 118, UA_BOT),
    w("00:51:29", "66.249.66.1", "GET /sitemap.xml HTTP/1.1", 200, 9330, UA_BOT),
    w("01:03:11", "10.0.5.9", "GET /health HTTP/1.1", 200, 2, UA_CURL),
    w("01:22:05", "198.51.100.24", "GET /phpmyadmin/ HTTP/1.1", 404, 162, UA_ZGRAB),
    w("01:22:06", "198.51.100.24", "GET /admin.php HTTP/1.1", 404, 162, UA_ZGRAB),
    w("01:33:11", "10.0.5.9", "GET /health HTTP/1.1", 200, 2, UA_CURL),
    w("01:47:52", "192.0.2.15", "GET /portal/reports HTTP/1.1", 200, 18244, UA_CHROME),
    w("02:03:11", "10.0.5.9", "GET /health HTTP/1.1", 200, 2, UA_CURL),

    # --- recon from the attacker ---
    w("02:14:02", ATTACKER, "GET /admin HTTP/1.1", 404, 162, UA_ATTACK),
    w("02:14:07", ATTACKER, "GET /.env HTTP/1.1", 404, 162, UA_ATTACK),
    w("02:14:11", ATTACKER, "GET /wp-login.php HTTP/1.1", 404, 162, UA_ATTACK),
    w("02:14:19", ATTACKER, "GET /backup.zip HTTP/1.1", 404, 162, UA_ATTACK),
    w("02:14:26", ATTACKER, "GET /uploads/ HTTP/1.1", 403, 199, UA_ATTACK),
    w("02:15:40", ATTACKER, "GET /portal/upload.php HTTP/1.1", 200, 3312, UA_ATTACK),

    # --- initial access: webshell upload (T1190) ---
    w("02:17:33", ATTACKER, "POST /portal/upload.php HTTP/1.1", 200, 512, UA_ATTACK),

    # --- webshell command execution (T1505.003 / T1059) ---
    w("02:17:58", ATTACKER, "GET /uploads/status.php?cmd=id HTTP/1.1", 200, 74, UA_ATTACK),
    w("02:18:44", ATTACKER, "GET /uploads/status.php?cmd=whoami HTTP/1.1", 200, 9, UA_ATTACK),
    w("02:19:02", ATTACKER, "GET /uploads/status.php?cmd=uname%20-a HTTP/1.1", 200, 131, UA_ATTACK),
    # a benign request lands mid-attack; the agent has to not care
    w("02:19:11", "192.0.2.15", "GET /portal/reports HTTP/1.1", 200, 18244, UA_CHROME),
    # --- credential access (T1003) ---
    w("02:19:20", ATTACKER, "GET /uploads/status.php?cmd=cat%20/etc/shadow HTTP/1.1", 200, 1284, UA_ATTACK),
    w("02:20:05", ATTACKER, "GET /uploads/status.php?cmd=cat%20/etc/passwd HTTP/1.1", 200, 2201, UA_ATTACK),
    w("02:21:37", ATTACKER, "GET /uploads/status.php?cmd=ls%20-la%20/home/svc_deploy/.ssh HTTP/1.1", 200, 318, UA_ATTACK),
    w("02:22:04", ATTACKER, "GET /uploads/status.php?cmd=cat%20/home/svc_deploy/.ssh/id_rsa HTTP/1.1", 200, 1679, UA_ATTACK),
    # --- lateral movement kicked off from the shell (T1021) ---
    w("02:24:33", ATTACKER, "GET /uploads/status.php?cmd=ssh%20-i%20/tmp/.k%20svc_deploy@10.0.2.20%20hostname HTTP/1.1", 200, 6, UA_ATTACK),
    w("02:26:14", ATTACKER, "GET /uploads/status.php?cmd=ssh%20-i%20/tmp/.k%20svc_deploy@10.0.2.20%20mysqldump HTTP/1.1", 200, 44, UA_ATTACK),

    # --- traffic carries on as if nothing happened ---
    w("02:33:11", "10.0.5.9", "GET /health HTTP/1.1", 200, 2, UA_CURL),
    w("03:03:11", "10.0.5.9", "GET /health HTTP/1.1", 200, 2, UA_CURL),
    w("03:14:56", "198.51.100.24", "GET /cgi-bin/test.cgi HTTP/1.1", 404, 162, UA_ZGRAB),
    w("03:33:11", "10.0.5.9", "GET /health HTTP/1.1", 200, 2, UA_CURL),
    w("04:03:11", "10.0.5.9", "GET /health HTTP/1.1", 200, 2, UA_CURL),
]

# --------------------------------------------------------------------------
# auth.log
# --------------------------------------------------------------------------
AUTH = [
    a("00:00:01", "web-01", "CRON[1841]: pam_unix(cron:session): session opened for user root by (uid=0)"),
    a("00:00:01", "web-01", "CRON[1841]: pam_unix(cron:session): session closed for user root"),
    # svc_deploy legitimately runs releases on web-01 -- which is why its SSH
    # private key is sitting on the box for the web shell to read later.
    a("00:41:12", "web-01", "CRON[2210]: pam_unix(cron:session): session opened for user svc_deploy by (uid=0)"),
    a("00:41:14", "web-01", "sudo:  svc_deploy : TTY=none ; PWD=/opt/app ; USER=root ; COMMAND=/usr/local/bin/deploy.sh --release 2026.07.31"),
    a("00:43:02", "web-01", "CRON[2210]: pam_unix(cron:session): session closed for user svc_deploy"),
    a("01:00:02", "db-01", "CRON[9042]: pam_unix(cron:session): session opened for user svc_backup by (uid=0)"),
    a("01:00:03", "db-01", "sudo:  svc_backup : TTY=none ; PWD=/ ; USER=root ; COMMAND=/usr/local/bin/nightly-backup.sh"),
    a("01:14:38", "db-01", "CRON[9042]: pam_unix(cron:session): session closed for user svc_backup"),
    a("01:31:20", "web-01", "sshd[3120]: Accepted publickey for jdoe from 10.0.5.12 port 60122 ssh2: RSA SHA256:Kd3fLp9wQe2vJhRs8mTaXcYbNu5Zi1Ao"),
    a("01:31:20", "web-01", "sshd[3120]: pam_unix(sshd:session): session opened for user jdoe by (uid=0)"),
    a("01:44:09", "web-01", "sshd[3120]: pam_unix(sshd:session): session closed for user jdoe"),
    a("02:00:01", "web-01", "CRON[4102]: pam_unix(cron:session): session opened for user root by (uid=0)"),
    a("02:00:01", "web-01", "CRON[4102]: pam_unix(cron:session): session closed for user root"),

    # --- webshell trying to escalate on web-01 ---
    a("02:22:10", "web-01", "sudo: pam_unix(sudo:auth): authentication failure; logname= uid=33 euid=0 tty= ruser= rhost=  user=www-data"),
    a("02:22:41", "web-01", "su: FAILED SU (to root) www-data on none"),

    # --- lateral movement to db-01 with the stolen svc_deploy key (T1021) ---
    a("02:24:51", "db-01", "sshd[20714]: Accepted publickey for svc_deploy from 10.0.1.10 port 43122 ssh2: RSA SHA256:7hTn2XqLw8ReVc4MdKp1Bz9YsAoJi3Uf"),
    a("02:24:51", "db-01", "sshd[20714]: pam_unix(sshd:session): session opened for user svc_deploy by (uid=0)"),
    a("02:25:30", "db-01", "sudo:  svc_deploy : TTY=pts/1 ; PWD=/home/svc_deploy ; USER=root ; COMMAND=/usr/bin/mysqldump --all-databases --result-file=/tmp/.cache/db.sql"),
    a("02:27:12", "db-01", "sudo:  svc_deploy : TTY=pts/1 ; PWD=/tmp/.cache ; USER=root ; COMMAND=/bin/tar -czf /tmp/.cache/db.tgz /tmp/.cache/db.sql"),
    a("02:33:04", "db-01", "sshd[20714]: pam_unix(sshd:session): session closed for user svc_deploy"),

    # --- benign morning activity ---
    a("03:00:01", "web-01", "CRON[5233]: pam_unix(cron:session): session opened for user root by (uid=0)"),
    a("03:00:01", "web-01", "CRON[5233]: pam_unix(cron:session): session closed for user root"),
    a("03:12:55", "db-01", "sshd[21980]: Failed password for invalid user oracle from 198.51.100.24 port 51234 ssh2"),
    a("03:12:58", "db-01", "sshd[21982]: Failed password for invalid user postgres from 198.51.100.24 port 51240 ssh2"),
    a("04:00:01", "web-01", "CRON[6011]: pam_unix(cron:session): session opened for user root by (uid=0)"),
    a("04:00:01", "web-01", "CRON[6011]: pam_unix(cron:session): session closed for user root"),
]

# --------------------------------------------------------------------------
# firewall.log
# --------------------------------------------------------------------------
FW = [
    f("00:03:11", ACTION="ALLOW", PROTO="TCP", SRC="10.0.5.9", SPT="44120", DST=WEB_HOST_IP, DPT="443", BYTES="1204", HOST="web-01"),
    f("00:19:02", ACTION="ALLOW", PROTO="TCP", SRC="192.0.2.15", SPT="52210", DST=WEB_HOST_IP, DPT="443", BYTES="18422", HOST="web-01"),
    f("01:00:04", ACTION="ALLOW", PROTO="TCP", SRC=DB_HOST_IP, SPT="49881", DST="10.0.9.5", DPT="2049", BYTES="8402318", HOST="db-01"),
    f("01:22:05", ACTION="ALLOW", PROTO="TCP", SRC="198.51.100.24", SPT="40122", DST=WEB_HOST_IP, DPT="443", BYTES="900", HOST="web-01"),
    f("01:31:20", ACTION="ALLOW", PROTO="TCP", SRC="10.0.5.12", SPT="60122", DST=WEB_HOST_IP, DPT="22", BYTES="44210", HOST="web-01"),
    f("02:02:44", ACTION="DENY", PROTO="TCP", SRC="45.83.64.19", SPT="6000", DST=WEB_HOST_IP, DPT="3389", BYTES="0", HOST="web-01"),

    # --- attacker inbound ---
    f("02:13:55", ACTION="ALLOW", PROTO="TCP", SRC=ATTACKER, SPT="55112", DST=WEB_HOST_IP, DPT="443", BYTES="3120", HOST="web-01"),
    f("02:17:30", ACTION="ALLOW", PROTO="TCP", SRC=ATTACKER, SPT="55180", DST=WEB_HOST_IP, DPT="443", BYTES="41288", HOST="web-01"),
    f("02:19:20", ACTION="ALLOW", PROTO="TCP", SRC=ATTACKER, SPT="55204", DST=WEB_HOST_IP, DPT="443", BYTES="6620", HOST="web-01"),

    # --- lateral movement web-01 -> db-01 over SSH ---
    f("02:24:49", ACTION="ALLOW", PROTO="TCP", SRC=WEB_HOST_IP, SPT="43122", DST=DB_HOST_IP, DPT="22", BYTES="128440", HOST="db-01"),

    f("02:26:31", ACTION="DENY", PROTO="TCP", SRC="45.83.64.19", SPT="6001", DST=DB_HOST_IP, DPT="3306", BYTES="0", HOST="db-01"),

    # --- exfiltration: 2.8 GB from db-01 straight back to the payload host ---
    f("02:31:07", ACTION="ALLOW", PROTO="TCP", SRC=DB_HOST_IP, SPT="51442", DST=ATTACKER, DPT="443", BYTES="2952790016", HOST="db-01"),

    f("03:00:04", ACTION="ALLOW", PROTO="TCP", SRC="10.0.1.10", SPT="49902", DST="10.0.9.5", DPT="2049", BYTES="1240880", HOST="web-01"),
    f("03:12:55", ACTION="ALLOW", PROTO="TCP", SRC="198.51.100.24", SPT="51234", DST=DB_HOST_IP, DPT="22", BYTES="1820", HOST="db-01"),
    f("04:03:11", ACTION="ALLOW", PROTO="TCP", SRC="10.0.5.9", SPT="44980", DST=WEB_HOST_IP, DPT="443", BYTES="1204", HOST="web-01"),
]

# --------------------------------------------------------------------------
# Alert queue: 2 that deserve investigation, 10 that a tired analyst drowns in.
# --------------------------------------------------------------------------
ALERTS = [
    {
        "id": "ALRT-1041",
        "time": f"{ISO_DAY}T02:17:58Z",
        "severity": "high",
        "title": "Possible web shell interaction on web-01",
        "host": "web-01",
        "src_ip": ATTACKER,
        "rule": "WEB-SHELL-CMD-PARAM",
        "detail": ("Requests to /uploads/status.php carrying a cmd= parameter from "
                   f"{ATTACKER}, moments after a POST to /portal/upload.php returned 200."),
    },
    {
        "id": "ALRT-1042",
        "time": f"{ISO_DAY}T02:31:07Z",
        "severity": "high",
        "title": "Large outbound transfer from db-01 to external host",
        "host": "db-01",
        "src_ip": DB_HOST_IP,
        "rule": "EGRESS-VOLUME-ANOMALY",
        "detail": f"2.75 GiB egress from db-01 to {ATTACKER}:443, ~90x the host's nightly baseline.",
    },
    {
        "id": "ALRT-1031",
        "time": f"{ISO_DAY}T01:22:05Z",
        "severity": "low",
        "title": "Web vulnerability scanner probing web-01",
        "host": "web-01",
        "src_ip": "198.51.100.24",
        "rule": "SCANNER-SIGNATURE-ZGRAB",
        "detail": "Sequential 404s for /phpmyadmin/, /admin.php from a known internet-wide scanner ASN.",
    },
    {
        "id": "ALRT-1032",
        "time": f"{ISO_DAY}T01:00:02Z",
        "severity": "low",
        "title": "Privileged cron execution on db-01",
        "host": "db-01",
        "src_ip": DB_HOST_IP,
        "rule": "SUDO-ROOT-COMMAND",
        "detail": "svc_backup ran /usr/local/bin/nightly-backup.sh as root, same as every night at 01:00.",
    },
    {
        "id": "ALRT-1033",
        "time": f"{ISO_DAY}T01:00:04Z",
        "severity": "low",
        "title": "Bulk NFS transfer from db-01",
        "host": "db-01",
        "src_ip": DB_HOST_IP,
        "rule": "EGRESS-VOLUME-ANOMALY",
        "detail": "8.4 MB to backup target 10.0.9.5:2049 during the nightly backup window.",
    },
    {
        "id": "ALRT-1034",
        "time": f"{ISO_DAY}T01:31:20Z",
        "severity": "medium",
        "title": "Interactive SSH login to web-01",
        "host": "web-01",
        "src_ip": "10.0.5.12",
        "rule": "SSH-INTERACTIVE-LOGIN",
        "detail": "jdoe authenticated by public key from the admin jump host 10.0.5.12.",
    },
    {
        "id": "ALRT-1035",
        "time": f"{ISO_DAY}T00:51:27Z",
        "severity": "low",
        "title": "Automated crawler traffic on web-01",
        "host": "web-01",
        "src_ip": "66.249.66.1",
        "rule": "BOT-USER-AGENT",
        "detail": "Googlebot fetched /robots.txt and /sitemap.xml.",
    },
    {
        "id": "ALRT-1036",
        "time": f"{ISO_DAY}T02:02:44Z",
        "severity": "low",
        "title": "Blocked inbound RDP attempt",
        "host": "web-01",
        "src_ip": "45.83.64.19",
        "rule": "FW-DENY-INBOUND",
        "detail": "Perimeter firewall dropped a single TCP/3389 connection attempt.",
    },
    {
        "id": "ALRT-1037",
        "time": f"{ISO_DAY}T03:12:55Z",
        "severity": "medium",
        "title": "SSH password failures on db-01",
        "host": "db-01",
        "src_ip": "198.51.100.24",
        "rule": "SSH-BRUTE-FORCE",
        "detail": "Two failed logins for invalid users oracle and postgres; password auth is disabled on this host.",
    },
    {
        "id": "ALRT-1038",
        "time": f"{ISO_DAY}T02:00:01Z",
        "severity": "low",
        "title": "Root cron session on web-01",
        "host": "web-01",
        "src_ip": WEB_HOST_IP,
        "rule": "ROOT-SESSION-OPENED",
        "detail": "Hourly root cron session, matches the schedule seen every hour in the log.",
    },
    {
        "id": "ALRT-1039",
        "time": f"{ISO_DAY}T00:19:02Z",
        "severity": "low",
        "title": "Portal login burst from single client",
        "host": "web-01",
        "src_ip": "192.0.2.15",
        "rule": "AUTH-RATE",
        "detail": "One 302 login redirect from a known corporate VPN egress address.",
    },
    {
        "id": "ALRT-1040",
        "time": f"{ISO_DAY}T03:00:04Z",
        "severity": "low",
        "title": "Scheduled config sync from web-01",
        "host": "web-01",
        "src_ip": WEB_HOST_IP,
        "rule": "EGRESS-VOLUME-ANOMALY",
        "detail": "1.2 MB to internal artifact store 10.0.9.5:2049 at the top of the hour.",
    },
]


def write_log(path, rows):
    ordered = sorted(rows, key=lambda r: datetime.strptime(r[0], "%H:%M:%S"))
    path.write_text("\n".join(line for _, line in ordered) + "\n", encoding="utf-8")
    return len(ordered)


def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    counts = {
        "web_access.log": write_log(DATA_DIR / "web_access.log", WEB),
        "auth.log": write_log(DATA_DIR / "auth.log", AUTH),
        "firewall.log": write_log(DATA_DIR / "firewall.log", FW),
    }
    (DATA_DIR / "alerts.json").write_text(json.dumps(ALERTS, indent=2) + "\n", encoding="utf-8")
    for name, n in counts.items():
        print(f"  {name:>16}  {n} lines")
    print(f"  {'alerts.json':>16}  {len(ALERTS)} alerts")


if __name__ == "__main__":
    main()
