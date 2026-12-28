"""Regenerate the fictional training data, never run against customer files."""

import json
from pathlib import Path

base = Path(__file__).resolve().parents[1] / "examples"
cases = [
    (
        "sql-down",
        "sql_connectivity",
        "SQL-TCP",
        "Orion",
        "SQL connection timeout",
        "No response from sql.lab.example on TCP port 1433",
    ),
    (
        "sql-auth",
        "sql_auth",
        "SQL-AUTH",
        "Orion",
        "Login failed for user",
        "Login denied by database",
    ),
    (
        "expired-cert",
        "certificate",
        "CERT",
        "Server_lab",
        "certificate expired",
        "Selected certificate is past its end date",
    ),
    (
        "agent",
        "agent",
        "AGENT",
        "masvc_lab",
        "agent communication failed",
        "Missed communication in test window",
    ),
    (
        "backlog",
        "backlog",
        "BACKLOG",
        "Eventparser_lab",
        "event backlog",
        "Queue increasing across three samples",
    ),
    (
        "repository",
        "repository",
        "REPO",
        "EpoApSvr_lab",
        "repository update failed",
        "Last distribution failed",
    ),
    (
        "disk",
        "disk",
        "DISK",
        "Eventparser_lab",
        "disk full",
        "No available space on data volume",
    ),
    (
        "dns",
        "dns",
        "DNS",
        "Orion",
        "DNS resolution failed",
        "Database hostname could not be resolved",
    ),
]
baseline = {
    "sql_connectivity": "TCP connection to sql.lab.example on port 1433 succeeded",
    "sql_auth": "Database accepted the application login",
    "certificate": "Handler certificate valid until 2026-10-17",
    "agent": "LAB-PC01 received its assigned policy",
    "backlog": "Event queue cleared after processing 18 files",
    "repository": "Repository sync completed",
    "disk": "Data volume D has 38 GB free",
    "dns": "sql.lab.example resolved to 192.0.2.15",
}
for case in ["healthy", *[x[0] for x in cases], "multi"]:
    d = base / case
    d.mkdir(parents=True, exist_ok=True)
    checks = []
    logs = {}
    expected = []
    for i, (tag, name, rid, src, msg, why) in enumerate(cases):
        bad = tag == case or case == "multi" and tag in ("sql-down", "backlog", "agent")
        checks.append(
            dict(
                name=name,
                status="fail" if bad else "pass",
                detail=why if bad else baseline[name],
            )
        )
        if (case in ("sql-down", "multi", "dns") and name == "sql_auth") or (
            case == "dns" and name == "sql_connectivity"
        ):
            checks[-1].update(status="unknown", detail="Prerequisite unavailable")
        if case not in ("multi", "healthy") and not bad:
            continue
        lines = logs.setdefault(src, [])
        lines.append(f"2026-01-01 08:3{i}:00 INFO [synthetic] {baseline[name]}")
        if bad:
            expected.append(rid)
            for minute in range(41, 44):
                lines.append(f"2026-01-01 08:{minute}:{i * 6:02d} ERROR [synthetic] {msg}")
    if case == "multi":
        logs["Eventparser_lab"].append(
            "2026-01-01 08:42:20 ERROR [synthetic] SQL connection timeout"
        )
    for src, lines in logs.items():
        (d / (src + ".log")).write_text("\n".join(sorted(lines)) + "\n", encoding="utf8")
    for name, obj in [
        (
            "health",
            dict(
                synthetic=True,
                checks=checks,
                inventory=dict(
                    observedUtc="2026-01-01T08:44:00Z",
                    hostname="LAB-EPO",
                    environment="synthetic",
                ),
            ),
        ),
        ("expected", expected),
    ]:
        (d / (name + ".json")).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf8")
