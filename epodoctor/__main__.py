"""Local CLI for ePO Doctor."""

import argparse
import json
from pathlib import Path

from . import dlp, secure
from .engine import analyze, load_rules
from .migration import assess
from .report import render
from .selftest import run as selftest

HOME = Path(__file__).resolve().parents[1]


def read(path):
    path = Path(path)
    data = json.loads(secure.read_bytes(path, 32 * 1024 * 1024).decode("utf-8-sig"), object_pairs_hook=dlp.unique)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    return data


def snapshot(path):
    h = read(path)
    if not isinstance(h.get("checks"), list):
        raise ValueError("Expected a checks array")
    if not isinstance(h.get("inventory", {}), dict):
        raise ValueError("Expected inventory to be an object")
    names = set()
    for c in h["checks"]:
        if (
            not isinstance(c, dict)
            or not isinstance(c.get("name"), str)
            or c.get("status") not in ("pass", "fail", "unknown")
        ):
            raise ValueError("Invalid check")
        name = c["name"].strip().casefold()
        if not name or name in names:
            raise ValueError("Missing or duplicate check name")
        names.add(name)
        c["name"] = name
    return h


def compare(before, after):
    def unpack(h):
        out = {"inventory." + k: v for k, v in h.get("inventory", {}).items()}
        for c in h["checks"]:
            out["check." + c["name"]] = [c["status"], c.get("detail", "")]
        return out

    a, b = map(unpack, (before, after))
    return {
        k: {"before": a.get(k), "after": b.get(k)}
        for k in sorted(a.keys() | b.keys())
        if k not in a or k not in b or a[k] != b[k]
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="epo-doctor", description="Offline ePO diagnostics • read only inputs"
    )
    cmd = parser.add_subparsers(dest="cmd", required=True)
    for name, desc in [
        ("demo", "Run a synthetic case"),
        ("analyze", "Inspect a log directory"),
        ("report", "Rebuild HTML from a trusted result"),
    ]:
        p = cmd.add_parser(name, help=desc)
        p.add_argument(
            "--out",
            type=Path,
            default=Path("output"),
            help="New output folder or empty directory",
        )
        p.add_argument("--encrypt", action="store_true", help="Write an encrypted bundle instead of plaintext")
        if name == "demo":
            p.add_argument(
                "case",
                nargs="?",
                default="multi",
                choices=sorted(d.name for d in (HOME / "examples").glob("*") if d.is_dir()),
            )
        else:
            p.add_argument("--input", type=Path, required=True)
        if name == "analyze":
            p.add_argument("--health", type=Path)
            p.add_argument("--matched-only", action="store_true", help="Omit unmatched events from the report")
            p.add_argument("--start", help="ISO time, UTC if unspecified")
            p.add_argument("--end", help="ISO time, UTC if unspecified")
    cmd.add_parser("migration", help="Review migration evidence and manual tasks").add_argument(
        "--health", type=Path, required=True
    )
    p = cmd.add_parser("compare", help="Print changed inventory and checks as JSON")
    for key in ("before", "after"):
        p.add_argument("--" + key, type=Path, required=True)
    cmd.add_parser("rules", help="Show installed rules").add_argument(
        "action", choices=["list"]
    )
    cmd.add_parser("selftest", help="Run all bundled examples offline")
    p = cmd.add_parser("dlp", help="Review DLP Endpoint status only. Never supply logs.")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument("--demo", nargs="?", const="unverified", choices=dlp.CASES)
    source.add_argument("--input", type=Path, help="Collect-Dlp.ps1 status JSON")
    for key in ("revision", "action", "receipt"):
        p.add_argument(
            "--" + key, choices=dlp.STATES, help="Operator observation, defaults to unknown"
        )
    p.add_argument("--out", type=Path, default=Path("output-dlp"))
    p.add_argument("--encrypt", action="store_true", help="Write an encrypted bundle")
    p = cmd.add_parser("decrypt", help="Open an encrypted bundle into a private directory (plaintext)")
    p.add_argument("--input", required=True, type=Path)
    p.add_argument("--out", required=True, type=Path)
    a = parser.parse_args(argv)
    if a.cmd == "selftest":
        if selftest(HOME / "examples"):
            raise SystemExit(1)
        return
    try:
        if a.cmd == "decrypt":
            blob = secure.read_bytes(a.input, secure.MAX_BUNDLE)
            files = secure.unpack(blob, secure.prompt())
            secure.secure_write(a.out, files)
            print("Private plaintext output:", a.out.absolute())
            return
        if a.cmd == "migration":
            print(json.dumps(assess(snapshot(a.health)), indent=2))
            return
        if a.cmd == "compare":
            print(json.dumps(compare(snapshot(a.before), snapshot(a.after)), indent=2))
            return
        if a.cmd == "rules":
            for rule in load_rules():
                print(rule["id"], rule["title"])
            return
        if a.cmd == "dlp":
            dlp.check_path(a.out)
            manual = (a.revision, a.action, a.receipt)
            if a.demo and any(manual):
                raise ValueError("Cannot combine synthetic examples with operator observations")
            values = (
                dlp.CASES[a.demo]
                if a.demo
                else (*dlp.local(a.input), *(m or "unknown" for m in manual))
            )
            data = dlp.assess(values, bool(a.demo))
        elif a.cmd == "report":
            data = read(a.input)
            if not all(
                isinstance(data.get(k), list) for k in ("events", "checks", "roots", "findings")
            ):
                raise ValueError("Expected an ePO Doctor result")
        else:
            demo = a.cmd == "demo"
            folder = HOME / "examples" / a.case if demo else a.input
            secure.check_path(folder)
            if not folder.is_dir():
                raise ValueError("Log directory missing")
            hp = folder / "health.json" if demo else a.health
            h = snapshot(hp) if hp else {}
            data = analyze(
                folder, h, start=getattr(a, "start", None), end=getattr(a, "end", None)
            )
            if getattr(a,"matched_only",False):
                data["events"] = [e for e in data["events"] if e["rules"]]
                data["stats"]["matched_only"] = True
            data["synthetic"] = (
                demo
                or h.get("synthetic") is True
                or (HOME / "examples") in folder.resolve().parents
            )
        html = dlp.render_dlp(data, a.demo) if a.cmd == "dlp" else render(data)
        files = {"report.html": html}
        if a.cmd != "report":
            files["findings.json"] = json.dumps(data, indent=2)
        if a.encrypt:
            files = {secure.BUNDLE_NAME: secure.pack(files, secure.prompt(confirm=True))}
        secure.secure_write(a.out, files)
        print("Encrypted report" if a.encrypt else "Private plaintext report", "|",
              (a.out / next(iter(files))).absolute())
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
        RecursionError,
    ) as e:
        parser.error(
            "DLP review failed. Use an unmodified status file and new output folder."
            if a.cmd == "dlp"
            else str(e)
        )


if __name__ == "__main__":
    main()
