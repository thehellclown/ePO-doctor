"""Snapshot-based migration triage. A human owns the final change decision."""

MANUAL = [
    "Confirm ePO build in the console and verify the target OS, SQL edition and build against the vendor matrix.",
    "Record database size, free space on SQL data/log volumes and expected growth with the DBA.",
    "Confirm the ePO service identity and database access using an approved application check.",
    "Export the installed extension list. Check supported upgrade paths and dependencies.",
    "Verify backup timestamps, recovery passphrase custody and a successful isolated restore test.",
    "Review certificate bindings, names, chain and validity through the planned migration window.",
    "Agree rollback criteria and verify fresh policy retrieval and event ingestion after cutover.",
]


def assess(snapshot):
    checks = {c["name"]: c for c in snapshot["checks"]}
    inventory = snapshot.get("inventory", {})
    relevant = [
        "disk",
        "service",
        "dns",
        "sql_connectivity",
        "sql_auth",
        "certificate",
        "backlog",
        "time",
    ]
    return {
        "decision": "Manual review required",
        "failures": [key for key in relevant if checks.get(key, {}).get("status") == "fail"],
        "unverified": [
            key for key in relevant if checks.get(key, {}).get("status", "unknown") == "unknown"
        ],
        "observations": [checks[key] for key in relevant if key in checks],
        "inventory": {
            k: inventory.get(k) for k in ("products", "services", "disks", "sqlHost", "sqlPort")
        },
        "manual_checks": MANUAL,
    }
