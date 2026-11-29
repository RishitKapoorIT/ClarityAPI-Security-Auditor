"""API access log triage & Incident Response (IR) analyzer."""

from collections import defaultdict
import re
from urllib.parse import unquote

from app.models import (
    IrPlaybook,
    LogIncident,
    LogTriageResponse,
    LogTriageSummary,
    Severity,
)

# Matches Nginx/Apache combined or simple "IP ... "METHOD /path ..." STATUS" lines
LOG_LINE_RE = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+.*?"(?P<method>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(?P<path>\S+)[^"]*"\s+(?P<status>\d{3})'
)

INJECTION_MARKERS = (
    "../",
    "..\\",
    "' or 1=1",
    "\" or 1=1",
    "union select",
    "<script",
    "%27%20or",
)

SENSITIVE_FILE_MARKERS = (
    "/.env",
    "/.git",
    "/wp-admin",
    "/phpinfo",
    "/etc/passwd",
    "/actuator/env",
)

SAMPLE_ATTACK_LOG = """192.168.1.45 - - [30/Nov/2026:02:10:01 +0000] "GET /api/users/101 HTTP/1.1" 200 412
192.168.1.45 - - [30/Nov/2026:02:10:02 +0000] "GET /api/users/102 HTTP/1.1" 200 418
192.168.1.45 - - [30/Nov/2026:02:10:03 +0000] "GET /api/users/103 HTTP/1.1" 200 409
192.168.1.45 - - [30/Nov/2026:02:10:04 +0000] "GET /api/users/104 HTTP/1.1" 200 415
203.0.113.88 - - [30/Nov/2026:02:11:10 +0000] "POST /api/auth/login HTTP/1.1" 401 92
203.0.113.88 - - [30/Nov/2026:02:11:11 +0000] "POST /api/auth/login HTTP/1.1" 401 92
203.0.113.88 - - [30/Nov/2026:02:11:12 +0000] "POST /api/auth/login HTTP/1.1" 401 92
203.0.113.88 - - [30/Nov/2026:02:11:13 +0000] "POST /api/auth/login HTTP/1.1" 401 92
203.0.113.88 - - [30/Nov/2026:02:11:14 +0000] "POST /api/auth/login HTTP/1.1" 403 92
198.51.100.14 - - [30/Nov/2026:02:12:05 +0000] "GET /api/files?name=../../etc/passwd HTTP/1.1" 400 110
198.51.100.14 - - [30/Nov/2026:02:12:07 +0000] "GET /api/search?q=' OR 1=1-- HTTP/1.1" 500 240
198.51.100.77 - - [30/Nov/2026:02:13:00 +0000] "GET /.env HTTP/1.1" 404 88
198.51.100.77 - - [30/Nov/2026:02:13:02 +0000] "GET /.git/config HTTP/1.1" 404 88
"""


def _normalize_id_path(path: str) -> tuple[str, str] | None:
    clean_path = path.split("?", 1)[0]
    match = re.match(r"^(.+?)/(\d+)(?:/.*)?$", clean_path)
    if not match:
        return None
    return match.group(1), match.group(2)


def analyze_access_logs(log_content: str) -> LogTriageResponse:
    """Analyze API access logs for enumeration, brute-force, injection, and recon."""
    lines = [ln.strip() for ln in log_content.splitlines() if ln.strip()]
    parsed_count = 0

    auth_failures: dict[str, list[str]] = defaultdict(list)
    enum_ids: dict[tuple[str, str], set[str]] = defaultdict(set)
    enum_lines: dict[tuple[str, str], list[str]] = defaultdict(list)
    injection_hits: dict[str, list[str]] = defaultdict(list)
    recon_hits: dict[str, list[str]] = defaultdict(list)

    for line in lines:
        m = LOG_LINE_RE.match(line)
        if not m:
            continue
        parsed_count += 1
        ip = m.group("ip")
        path = m.group("path")
        status = int(m.group("status"))
        decoded_lower = unquote(path).lower()

        if status in (401, 403):
            auth_failures[ip].append(line)

        norm = _normalize_id_path(path)
        if norm and status == 200:
            prefix, obj_id = norm
            enum_ids[(ip, prefix)].add(obj_id)
            enum_lines[(ip, prefix)].append(line)

        if any(marker in decoded_lower for marker in INJECTION_MARKERS):
            injection_hits[ip].append(line)

        if any(marker in decoded_lower for marker in SENSITIVE_FILE_MARKERS):
            recon_hits[ip].append(line)

    incidents: list[LogIncident] = []

    for (ip, prefix), ids in enum_ids.items():
        if len(ids) >= 4:
            incidents.append(
                LogIncident(
                    id=f"log-bola-enum-{ip}-{prefix}",
                    title=f"Sequential BOLA / IDOR Enumeration on {prefix}/{{id}}",
                    severity=Severity.HIGH,
                    source_ip=ip,
                    mitre_id="T1087",
                    mitre_name="Account / Resource Discovery",
                    count=len(enum_lines[(ip, prefix)]),
                    description=f"IP {ip} accessed {len(ids)} distinct object IDs under {prefix} with HTTP 200 responses.",
                    sample_lines=enum_lines[(ip, prefix)][:4],
                    ir_playbook=IrPlaybook(
                        containment=f"Temporarily rate-limit or block {ip} and revoke any associated bearer tokens.",
                        eradication="Enforce object-level ownership checks (resource.owner_id == current_user.id) and replace sequential IDs with UUIDs.",
                        verification="Re-run ClarityAPI BOLA/IDOR audit with User A & User B tokens to confirm 403 Forbidden.",
                    ),
                )
            )

    for ip, hit_lines in auth_failures.items():
        if len(hit_lines) >= 5:
            incidents.append(
                LogIncident(
                    id=f"log-auth-bruteforce-{ip}",
                    title="Authentication Brute-Force / Token Tampering Spike",
                    severity=Severity.HIGH,
                    source_ip=ip,
                    mitre_id="T1110",
                    mitre_name="Brute Force",
                    count=len(hit_lines),
                    description=f"IP {ip} triggered {len(hit_lines)} HTTP 401/403 responses in the log window.",
                    sample_lines=hit_lines[:4],
                    ir_playbook=IrPlaybook(
                        containment=f"Apply IP/account lockout or WAF rate-limiting for {ip}.",
                        eradication="Enable exponential backoff, CAPTCHA/MFA on auth endpoints, and monitor credential stuffing.",
                        verification="Confirm 429 Too Many Requests triggers after threshold attempts.",
                    ),
                )
            )

    for ip, hit_lines in injection_hits.items():
        incidents.append(
            LogIncident(
                id=f"log-injection-{ip}",
                title="Path Traversal / Injection Probe Detected",
                severity=Severity.HIGH,
                source_ip=ip,
                mitre_id="T1190",
                mitre_name="Exploit Public-Facing Application",
                count=len(hit_lines),
                description=f"IP {ip} sent {len(hit_lines)} request(s) containing traversal or SQL/XSS payload markers.",
                sample_lines=hit_lines[:4],
                ir_playbook=IrPlaybook(
                    containment=f"Block {ip} at the edge/WAF and check if any probe returned HTTP 200 or 500.",
                    eradication="Use parameterized queries, strict path normalization, and schema validation.",
                    verification="Replay the sanitized probe and confirm safe 400/422 rejection without stack traces.",
                ),
            )
        )

    for ip, hit_lines in recon_hits.items():
        incidents.append(
            LogIncident(
                id=f"log-recon-{ip}",
                title="Sensitive File & Config Probing",
                severity=Severity.MEDIUM,
                source_ip=ip,
                mitre_id="T1595",
                mitre_name="Active Scanning",
                count=len(hit_lines),
                description=f"IP {ip} probed for exposed config/secret paths (.env, .git, admin).",
                sample_lines=hit_lines[:4],
                ir_playbook=IrPlaybook(
                    containment=f"Verify all {len(hit_lines)} probes returned 404/403 and block noisy scanners if needed.",
                    eradication="Ensure dotfiles (.env, .git) are excluded from web roots and static hosting.",
                    verification="Confirm direct requests to /.env and /.git/config return 404.",
                ),
            )
        )

    summary = LogTriageSummary(
        total_lines=len(lines),
        parsed_lines=parsed_count,
        total_incidents=len(incidents),
        high=sum(1 for i in incidents if i.severity == Severity.HIGH),
        medium=sum(1 for i in incidents if i.severity == Severity.MEDIUM),
        low=sum(1 for i in incidents if i.severity == Severity.LOW),
    )

    return LogTriageResponse(incidents=incidents, summary=summary)
