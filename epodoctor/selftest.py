"""Check the packaged examples without contacting a live environment."""

import json

from .engine import analyze
from .report import render

CASES = (
    "healthy",
    "sql-down",
    "sql-auth",
    "expired-cert",
    "agent",
    "backlog",
    "repository",
    "disk",
    "dns",
    "multi",
)


def run(examples):
    failures = 0
    print("Offline self-test | synthetic inputs only")
    for name in CASES:
        case = examples / name
        try:
            expected = sorted(json.loads((case / "expected.json").read_text(encoding="utf8")))
            health = json.loads((case / "health.json").read_text(encoding="utf8"))
            if health.get("synthetic") is not True:
                raise ValueError("Missing synthetic marker")
            for mode, snapshot in [("logs", None), ("logs + snapshot", health)]:
                result = analyze(case, snapshot)
                found = sorted(f["id"] for f in result["findings"])
                if not result["events"] or found != expected:
                    raise ValueError(
                        f"{mode} expected {expected}, got {found}. Check the fixture logs."
                    )
                if name == "multi":
                    sql = next((r for r in result["roots"] if r["id"] == "SQL-TCP"), {})
                    if sql.get("confidence") != ("High" if snapshot else "Medium"):
                        raise ValueError(f"Unexpected SQL confidence in {mode}")
                render(dict(result, synthetic=True))
            print(f"PASS  {name:15} {', '.join(expected) or 'no matches'}")
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
            failures += 1
            print(f"FAIL  {name:15} {error}")
    print(
        f"{len(CASES) - failures}/{len(CASES)} cases passed in both modes. Live ePO and Windows collection not tested."
    )
    return failures
