"""Status-only DLP Endpoint review. Never read logs, filenames or incident content."""

import json
import os
import stat
from html import escape
from pathlib import Path

STATES = ("pass", "fail", "unknown")
LOCAL = ("dlp_install", "dlp_service")
NAMES = (*LOCAL, "revision", "action", "receipt")
CASES = {
    "unverified": ("pass", "pass", "unknown", "unknown", "unknown"),
    "stopped": ("pass", "fail", "unknown", "unknown", "unknown"),
    "mismatch": ("pass", "pass", "fail", "unknown", "unknown"),
    "action": ("pass", "pass", "pass", "fail", "pass"),
    "missing": ("pass", "pass", "pass", "pass", "fail"),
    "inaccessible": ("unknown",) * 5,
    "matched": ("pass",) * 5,
}
LABELS = (
    "Service registration",
    "Windows service",
    "Policy revision",
    "Expected action",
    "Incident in ePO",
)
GUIDE = (
    (
        "A DLP service is registered. This alone cannot verify the installation.",
        "",
        "Confirm the client build and access to Windows services.",
    ),
    (
        "The service was running at collection time.",
        "The service was stopped or paused. Check its state and local service events before making changes.",
        "Check service permissions and whether the installed build uses a recognized name.",
    ),
    (
        "The revisions matched for the selected policy.",
        "Compare the assignment and last policy update before checking rule behavior.",
        "Compare the assigned revision in DLP Policy Manager with the client Tasks tab.",
    ),
    (
        "The observed action matched the expected action for one controlled test.",
        "Check the assigned rule, channel, exceptions and expected action.",
        "Record the outcome of an approved test with fictional data. A running service cannot verify enforcement.",
    ),
    (
        "The expected test incident was visible in DLP Incident Manager.",
        "Check filters, the reporting window and agent communication. Absence alone does not establish a transport fault.",
        "If reporting is expected, verify the same test in DLP Incident Manager after the reporting window.",
    ),
)


def unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise ValueError
        result[k] = v
    return result


def check_path(path):
    """Reject network syntax and existing linked ancestors before file operations."""
    if str(path).startswith(("//", "\\\\")) or ".." in path.parts:
        raise ValueError("Use a local path")
    absolute = path.absolute()
    if os.name == "nt":
        import ctypes

        if (
            len(absolute.drive) != 2
            or ":" in str(absolute)[2:]
            or ctypes.windll.kernel32.GetDriveTypeW(absolute.anchor) != 3
        ):
            raise ValueError("Use a local fixed drive")
    for part in [*reversed(absolute.parents), absolute]:
        try:
            info = part.lstat()
        except FileNotFoundError:
            break
        if (
            stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError("Linked paths are not supported")


def local(path):
    try:
        p = Path(path)
        check_path(p)
        if p.is_symlink() or not p.is_file() or p.suffix.lower() != ".json":
            raise ValueError
        with p.open("rb") as f:
            raw = f.read(8193)
        if len(raw) > 8192:
            raise ValueError
        obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
        if (
            not isinstance(obj, dict)
            or set(obj) != {"checks"}
            or not isinstance(obj["checks"], list)
            or len(obj["checks"]) != 2
        ):
            raise ValueError
        rows = {}
        for c in obj["checks"]:
            if (
                not isinstance(c, dict)
                or set(c) != {"name", "status"}
                or c["name"] not in LOCAL
                or c["status"] not in STATES
            ):
                raise ValueError
            rows[c["name"]] = c["status"]
        if (
            set(rows) != set(LOCAL)
            or rows["dlp_install"] == "fail"
            or (rows["dlp_install"] == "unknown" and rows["dlp_service"] != "unknown")
        ):
            raise ValueError
        return tuple(rows[n] for n in LOCAL)
    except (OSError, ValueError, TypeError, RecursionError):
        raise ValueError(
            "Use an unmodified Collect-Dlp.ps1 status file. No DLP content or extra fields are accepted."
        ) from None


def assess(values, synthetic=False):
    if len(values) != 5 or any(s not in STATES for s in values) or values[0] == "fail":
        raise ValueError("Invalid DLP status")
    if values[0] == "unknown" and values[1] != "unknown":
        raise ValueError("Conflicting registration and service observations")
    statuses = dict(zip(NAMES, values))
    title = "All five checks matched for this one test"
    if "fail" in values:
        title = LABELS[values.index("fail")] + " needs investigation"
    elif "unknown" in values:
        title = "Evidence incomplete"
        if values[:2] == ("pass", "pass") and values[3] == "unknown":
            title = "Service running. Enforcement unverified."
    rows = [
        dict(
            name=n,
            label=LABELS[i],
            status=s,
            source="Windows snapshot"
            if i < 2
            else ("Operator" if s != "unknown" else "Manual check pending"),
            detail=GUIDE[i][STATES.index(s)],
        )
        for i, (n, s) in enumerate(statuses.items())
    ]
    return dict(synthetic=synthetic, mode="DLP Endpoint", summary=title, checks=rows)


def panel(data):
    rows = []
    for check in data["checks"]:
        label, source, status, detail = [
            escape(check[k]) for k in ("label", "source", "status", "detail")
        ]
        rows.append(
            f'<div class="line"><div><b>{label}</b><small>{source}</small></div><strong class="{status}">{status}</strong><div>{detail}</div></div>'
        )
    return (
        f'<h2>{escape(data["summary"])}</h2><div class="line head"><span>Observation</span><span>Result</span><span>What it means</span></div>'
        + "".join(rows)
    )


def render_dlp(data, selected=None):
    title = "Synthetic demo" if data["synthetic"] else "Imported status file"
    body = panel(data)
    if selected:
        names = [
            "Service only",
            "Service stopped",
            "Revision mismatch",
            "Action mismatch",
            "Missing incident",
            "No access",
            "Test matched",
        ]
        body = '<nav aria-label="Synthetic examples">'
        for (name, values), label in zip(CASES.items(), names):
            body += f'<input type="radio" name="case" id="{name}" {"checked" if name == selected else ""}><label for="{name}">{label}</label>'
        body += "</nav>"
        for name, values in CASES.items():
            body += f'<section id="p-{name}">{panel(assess(values, True))}</section>'
    switches = "".join(
        f"main:has(#{name}:checked) #p-{name}{{display:block}}" for name in CASES
    )
    return (
        PAGE.replace("SWITCHES", switches)
        .replace("MODELABEL", title)
        .replace("REPORTBODY", body)
    )


PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';base-uri 'none';form-action 'none'"><title>ePO Doctor | DLP Endpoint</title>
<style>
*{box-sizing:border-box}body{margin:0;color:#172533;font:15px/1.5 'Segoe UI',Arial,sans-serif}header,main{width:min(1100px,92%);margin:auto}
header{padding:20px 0;border-bottom:1px solid #ccd6df;display:flex;align-items:center;gap:18px}header b{font-size:22px;letter-spacing:-.8px}
h1{font-size:18px;margin:28px 0 4px}p,small,footer{color:#4b5e72}p{margin:0 0 20px}nav{display:flex;gap:4px;flex-wrap:wrap;border-bottom:1px solid #ccd6df}
input{position:absolute;opacity:0;width:1px}label{cursor:pointer;font-size:14px;padding:9px;border-bottom:3px solid transparent}input:focus-visible+label{outline:2px solid #1456b4}input:checked+label{color:#1456b4;border-color:currentColor;background:#eef5ff}
h2{margin:28px 0 20px;letter-spacing:-.6px;font-size:24px}
.line{display:grid;grid-template-columns:25% 15% 1fr;border-bottom:1px solid #d5dde3;gap:10px;padding:15px 12px;align-items:baseline}
small{display:block}strong,.head,header span{font:600 12px/1.4 Consolas,monospace;text-transform:uppercase;letter-spacing:.5px}
.head{background:#f4f6f8;color:#536375;padding:9px 12px}.pass{color:#136544}.fail{color:#b42927}.unknown{color:#8e5300}
footer{font-size:13px;padding:16px 0}section{display:none}SWITCHES
@supports not selector(:has(*)){section{display:block}nav{display:none}}
@media(max-width:650px){.line{grid-template-columns:1fr auto;padding:12px 0}.line div:last-child{grid-column:1/-1}.head{display:none}label{padding:6px}h2{font-size:21px}}
@media print{nav{display:none}.line{break-inside:avoid}}
</style><header><b>ePO Doctor</b><span>MODELABEL</span></header><main><h1>Trellix DLP Endpoint for Windows</h1>
<p>Only the first two observations come from Windows. The operator verifies the policy, action and incident for the same test.</p>REPORTBODY<footer>Scope limited to one endpoint and one observation window. Unknown means the check is unverified. This report cannot certify compliance or approve deployment.</footer></main></html>"""
