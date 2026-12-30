"""Bounded offline log analysis. Text matches are hypotheses, never confirmed diagnoses."""

import codecs
import json
import io
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path

from .secure import check_path

RULES = Path(__file__).resolve().parents[1] / "rules"
COMPONENTS = {
    "orion": "Application Server",
    "server": "Agent Handler",
    "eventparser": "Event Parser",
    "epoapsvr": "Repository",
    "masvc": "Agent",
    "mcscript": "Agent updater",
    "replication": "Replication",
}
STAMP = re.compile(
    r"\b\d{4}[-/]\d\d[-/]\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?"
)
SECRET = re.compile(
    r"""(?ix)\b((?:sql[_-]?)?password|passwd|pwd|(?:access|refresh|id)?[_-]?token|"""
    r"""session[_-]?id|authorization|(?:client[_-]?)?secret|api[_-]?key|"""
    r"""user(?:name)?|uid|cookie|bearer|login\ failed\ for\ user)\b["']?\s*(?:[:=]|\s).*"""
)
LOG = re.compile(r"\.log(?:[._-][\d.-]+|\.bak|\.old)?$", re.I)


def redact(value):
    """Conservatively suppress the rest of lines with recognized secret labels."""
    text = SECRET.sub(r"\1=[redacted]", str(value))
    return re.sub(r"://[^/\s@]+@", "://[redacted]@", text)


def load_rules(directory=RULES):
    """Only the JSON subset of YAML is accepted. Match terms are literals."""
    rules, ids = [], set()
    for file in sorted(Path(directory).glob("*.yaml")):
        r = json.loads(file.read_text(encoding="utf-8"))
        for key in ("id", "component", "title", "cause", "verify", "check"):
            if not isinstance(r.get(key), str) or (key != "check" and not r[key]):
                raise ValueError(f"Invalid {key} in {file.name}")
        for key in ("any", "exclude", "requires", "steps", "references"):
            if not isinstance(r.get(key), list) or not all(
                isinstance(s, str) and s for s in r[key]
            ):
                raise ValueError(f"Invalid {key} in {file.name}")
        if (
            r["id"] in ids
            or not r["any"]
            or not r["steps"]
            or not r["references"]
            or r.get("severity") not in ("critical", "warning", "info")
        ):
            raise ValueError(f"Invalid or duplicate rule in {file.name}")
        ids.add(r["id"])
        rules.append(r)
    if not rules:
        raise ValueError("No rules installed")
    return rules


def _utc(value):
    dt = datetime.fromisoformat(
        value.replace("/", "-").replace(",", ".").replace("Z", "+00:00")
    )
    return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


class _BoundedRaw(io.RawIOBase):
    """Limit bytes read even if a log grows after size inspection."""
    def __init__(self, source, limit):
        self.source, self.remaining = source, limit

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.remaining <= 0:
            return 0
        chunk = self.source.read(min(len(buffer), self.remaining))
        buffer[:len(chunk)] = chunk
        self.remaining -= len(chunk)
        return len(chunk)


def _records(path, stats, limit):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd,"rb") as raw:
        if not stat.S_ISREG(os.fstat(raw.fileno()).st_mode):
            stats["skipped"] += 1
            return
        bounded = io.BufferedReader(_BoundedRaw(raw, limit))
        sample = bounded.peek(8192)[:8192]
        if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
            encoding = "utf-16"
        elif b"\x00" in sample:
            stats["skipped"] += 1
            return
        else:
            try:
                codecs.getincrementaldecoder("utf-8-sig")().decode(sample, final=len(sample) < 8192)
                encoding = "utf-8-sig"
            except UnicodeDecodeError:
                encoding = "cp1252"
        stream = io.TextIOWrapper(bounded, encoding=encoding, errors="replace")
        stats["files"] += 1
        row = None
        number = 0
        while line := stream.readline(8192):
            number += 1
            stats["lines"] += 1
            if len(line) == 8192 and not line.endswith("\n"):
                stats["truncated"] += 1
                while (tail := stream.readline(8192)) and not tail.endswith("\n"):
                    pass
            line = line.rstrip()
            if not line:
                continue
            match = STAMP.search(line[:96])
            if not match and row and line.startswith((" ", "\t", "Caused by:", "Suppressed:")):
                row[2] = (row[2] + "\n" + line)[:8192]
                continue
            if row:
                yield row
            stamp = None
            if match:
                try:
                    stamp = _utc(match.group())
                except (ValueError, OverflowError):
                    pass
            row = [number, stamp, line]
        if row:
            yield row


def _checks(health):
    rows = health.get("checks", [])
    if not isinstance(rows, list) or len(rows) > 1000:
        raise ValueError("Expected an array of up to 1000 checks")
    for row in rows:
        if (
            not isinstance(row, dict)
            or not isinstance(row.get("name"), str)
            or row.get("status") not in ("pass", "fail", "unknown")
        ):
            raise ValueError("Invalid health check")
        yield dict(
            name=redact(row["name"][:128]),
            status=row["status"],
            detail=redact(str(row.get("detail", ""))[:1024]),
        )


def _sql_pair(hits, probe):
    """Prefer contemporaneous evidence, never two rotated logs of the same role."""
    best = rank = None
    latest = {}
    for when, component, ref in sorted(hits):
        for other, (prior, prior_ref) in latest.items():
            gap = (when - prior).total_seconds()
            if component == other or gap > 600:
                continue
            distance = (
                max(abs((t - probe).total_seconds()) for t in (prior, when)) if probe else 0
            )
            # Within the probe window, show the tightest cross-component pair.
            score = (distance > 600, gap, distance)
            if rank is None or score < rank:
                rank = score
                best = (
                    other,
                    component,
                    gap,
                    prior_ref,
                    ref,
                    probe is not None and distance <= 600,
                )
        latest[component] = (when, ref)
    return best


def _correlate(findings, hits, failed, observed):
    """Look for independent SQL symptoms in one short, normalized UTC interval."""
    roots = []
    for f in findings:
        key = f["id"]
        supported = key in failed
        reason = "A health check reported failure." if supported else "Text match only."
        title = f["title"]
        evidence = list(f["evidence"][:3])
        alternatives = ["A transient condition or a message from another system."]
        missing = [f["verify"]]
        if key == "SQL-TCP":
            alternatives = [
                "Incorrect instance or port.",
                "Listener unavailable.",
                "Network filtering or latency.",
            ]
            missing += [
                "Confirm the same SQL target and observation window.",
                "SQL listener logs.",
            ]
            pair = _sql_pair(hits, observed if supported else None)
            if pair:
                other, component, gap, prior_ref, ref, fresh = pair
                title = "Possible shared SQL connectivity failure"
                f["confidence"] = "High" if fresh and "CLOCK" not in failed else "Medium"
                unit = "second" if gap == 1 else "seconds"
                reason = f"{other} and {component} logged SQL errors {gap:g} {unit} apart."
                if supported:
                    reason += " The TCP check to the SQL port failed."
                    if observed is None:
                        reason += " The check has no timestamp."
                    elif not fresh:
                        reason += " The check falls outside the 10-minute window."
                else:
                    reason += " No failed SQL port check corroborates these entries."
                if "CLOCK" in failed:
                    reason += " Clock check failed. Verify the timestamps."
                evidence = [prior_ref, ref] + [x for x in evidence if x.startswith("health:")]
        roots.append(
            dict(
                title=title,
                confidence=f["confidence"],
                evidence=evidence,
                alternatives=alternatives,
                missing=missing,
                reason=reason,
                id=key,
            )
        )
    return sorted(roots, key=lambda r: ["High", "Medium", "Low"].index(r["confidence"]))


def _linked(path):
    """Reject links including Windows junctions on Python 3.11."""
    try:
        info = path.lstat()
    except OSError:
        return True
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


# Qualify ambiguous phrases without allowing regexes in rule files.
def _ambiguous_match(key, text):
    if key == "SQL-TCP":
        if "tcp/ip connection to the host" in text and not re.search(
            r"\b(?:failed|refused|timed? out|unreachable|timeout|could not)\b", text
        ):
            return True
        return bool(re.search(r"connection timeout\s*(?:=|configured|set to|:\s*\d)", text))
    if key == "BACKLOG":
        return bool(re.search(r"\bbacklog\s*[:=]\s*0\b", text))
    if key == "TLS":
        return bool(re.search(r"\bhandshake failed count\s*[:=]\s*0\b", text))
    return False


def analyze(
    folder,
    health=None,
    *,
    start=None,
    end=None,
    max_events=3000,
    max_files=500,
    max_bytes=256 * 1024 * 1024,
):
    """Analyze a single environment. Time bounds affect log events only."""
    folder = Path(folder)
    check_path(folder)
    if _linked(folder) or not folder.is_dir():
        raise ValueError("Expected a real log directory")
    lo, hi = _utc(start) if start else None, _utc(end) if end else None
    if lo and hi and lo > hi:
        raise ValueError("Start is after end")
    checks = list(_checks(health or {}))
    observed = (health or {}).get("inventory", {}).get("observedUtc")
    if observed is not None:
        observed = _utc(str(observed))
    rules = load_rules()
    stats = dict(
        files=0,
        lines=0,
        events=0,
        duplicates=0,
        skipped=0,
        truncated=0,
        unmatched=0,
        undated=0,
        filtered=0,
    )
    events, hits, groups, failed = [], [], {}, set()

    def record(rule, evidence, time=""):
        key = rule["id"]
        if key not in groups:
            f = {
                k: rule[k]
                for k in (
                    "id",
                    "title",
                    "component",
                    "severity",
                    "cause",
                    "references",
                    "verify",
                )
            }
            f.update(
                count=0,
                evidence=[],
                steps=rule["steps"] + [rule["verify"]],
                confidence="Low",
                first="",
                last="",
            )
            groups[key] = f
        f = groups[key]
        f["count"] += 1
        if len(f["evidence"]) < 8:
            f["evidence"].append(evidence)
        if time:
            f["first"] = min(f["first"] or time, time)
            f["last"] = max(f["last"], time)
        return f

    for check in checks:
        if check["status"] == "fail":
            for rule in rules:
                if rule["check"] and rule["check"] == check["name"]:
                    failed.add(rule["id"])
                    record(rule, f"health:{check['name']} {check['detail']}")["confidence"] = (
                        "Medium"
                    )

    # Normalize literal terms once. No rule can inject a regular expression.
    terms = [
        (
            r,
            [s.lower() for s in r["any"]],
            [s.lower() for s in r["requires"]],
            [s.lower() for s in r["exclude"]],
        )
        for r in rules
    ]
    seen = set()

    def scan(path, size):
        prefix = re.split(r"[_.-]", path.name.lower())[0]
        component = COMPONENTS.get(prefix, "Unknown")
        relative = redact(path.relative_to(folder).as_posix())[:256]
        for n, timestamp, message in _records(path, stats, size):
            if not timestamp:
                stats["undated"] += 1
            if (lo and (not timestamp or timestamp < lo)) or (
                hi and (not timestamp or timestamp > hi)
            ):
                stats["filtered"] += 1
                continue
            stats["events"] += 1
            time = (
                timestamp.isoformat(timespec="seconds").replace("+00:00", "Z")
                if timestamp
                else ""
            )
            source = f"{relative}:{n}"
            safe = redact(message)[:1200]
            text = message.lower()
            ids = []
            severity = (
                "warning" if re.search(r"\b(error|warn(?:ing)?|fatal)\b", text) else "info"
            )
            for rule, any_of, required, excluded in terms:
                if not any(s in text for s in any_of) or not all(s in text for s in required):
                    continue
                if any(s in text for s in excluded) or _ambiguous_match(rule["id"], text):
                    continue
                evidence = f"{source} {safe[:350]}"
                record(rule, evidence, time)
                ids.append(rule["id"])
                if rule["severity"] == "critical" or severity == "info":
                    severity = rule["severity"]
                if (
                    rule["id"] == "SQL-TCP"
                    and timestamp
                    and component
                    in (
                        "Application Server",
                        "Event Parser",
                        "Agent Handler",
                        "Repository",
                    )
                ):
                    if len(hits) < 10000:
                        hits.append((timestamp, component, evidence))
                    else:
                        stats["truncated"] += 1
            if not ids:
                stats["unmatched"] += 1
            else:
                signature = (component, STAMP.sub("", safe))
                if signature in seen:
                    stats["duplicates"] += 1
                elif len(seen) < 10000:
                    seen.add(signature)
            if len(events) < max_events:
                events.append(
                    dict(
                        time=time,
                        component=component,
                        message=safe,
                        source=source,
                        severity=severity,
                        rules=ids,
                    )
                )
            else:
                stats["truncated"] += 1

    def on_error(_):
        stats["skipped"] += 1

    for index, (directory, dirs, files) in enumerate(os.walk(folder, onerror=on_error)):
        if index >= 2000:
            stats["skipped"] += 1
            break
        dirs[:] = sorted(d for d in dirs if not _linked(Path(directory) / d))
        for name in sorted(files):
            if not LOG.search(name):
                continue
            path = Path(directory) / name
            try:
                if _linked(path) or not path.is_file() or stats["files"] >= max_files:
                    stats["skipped"] += 1
                    continue
                size = path.stat().st_size
                if size > max_bytes:
                    stats["skipped"] += 1
                    continue
                max_bytes -= size
                scan(path, size)
            except (OSError, UnicodeError):
                stats["skipped"] += 1
    findings = sorted(groups.values(), key=lambda f: (f["severity"] != "critical", -f["count"]))
    return dict(
        findings=findings,
        checks=checks,
        stats=stats,
        roots=_correlate(findings, hits, failed, observed),
        events=sorted(events, key=lambda e: e["time"] or "~"),
    )
