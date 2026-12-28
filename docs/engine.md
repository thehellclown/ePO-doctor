# Reading the diagnostic engine

Run from the extracted project directory with Python 3.11 or newer. Pick an unused output directory for each run.

```powershell
python -m epodoctor demo multi --out study-multi
python -m epodoctor analyze --input examples/multi --out study-logs-only
python -m unittest tests.test_engine tests.test_scenarios
```

Open both reports. In the synthetic case, the first Orion timeout is 80 seconds before the Event Parser timeout. The report pairs it with the more recent Orion entry, 20 seconds earlier. The first command also loads a failed TCP probe. The second sees the same log entries without that probe. Compare the reasoning under the SQL hypothesis. Neither run can tell whether the listener stopped, the port changed or a firewall blocked traffic.

## Follow one line through epodoctor/engine.py

1. `analyze` walks a single case folder and checks file sizes. Keep unrelated environments and investigations separate. Filename prefixes identify components, so renaming files may change the result. Unknown log names still undergo text matching.
2. `_records` reads bounded chunks and keeps one pending record. An indented stack frame or a line beginning with `Caused by:` or `Suppressed:` without its own timestamp joins the preceding record. The source points to its first line.
3. `STAMP` searches the first 96 characters. In the regular expression, `\d{4}` matches a four-digit year, `[-/]` allows either date separator and `[ T]` separates the date and time. A UTC offset changes the instant used for correlation. Timestamps without an offset are assumed UTC. Normalize local-time logs before combining machines. The engine cannot infer clock drift, daylight savings or locale-specific dates.
4. `scan` checks the original record against literal terms. It retains a redacted excerpt and a relative source reference. Review the original locally to verify the context. The redactor covers selected labeled secrets and URL credentials. It can miss arbitrary credentials, personal data and infrastructure details. Keep all reports private by default.
5. `record` groups by rule ID. A finding count includes both matching records and matching failed checks. A duplicate is a repeated matched message excerpt in one component after removing recognized timestamps. Different messages can support the same finding.
6. `_correlate` orders eligible SQL records and compares the latest observations from distinct server components. Other rules currently produce individual hypotheses. Backlog and agent failures in the example need separate verification.

## Confidence and evidence limits

| Evidence | Interpretation |
| --- | --- |
| Log match alone | Low. A quoted error or old incident can match. |
| Failed named check | Medium. Check target and scope manually. |
| SQL-TCP in two distinct server components within 600 seconds | Medium. Eligible components are Application Server, Event Parser, Agent Handler and Repository. |
| Same pair plus failed sql_connectivity check | High if the time check did not fail and inventory.observedUtc is present and within 600 seconds of both records. |

High means stronger support for a shared symptom. The engine prefers pairs inside the failed TCP check’s 10-minute window, then the shortest time gap, caps an undated probe at Medium and cannot independently verify target identity. Verify the clocks even if their status is unknown. A successful check does not erase an earlier failure. The order of entries does not prove causation.

- Supported inputs include ordinary .log files, numeric rotations such as .log.1 and suffixes .log.old or .log.bak. Extract compressed files separately in a safe environment. The first 8 KiB guide UTF-8, BOM-marked UTF-16 or Windows-1252 decoding. Invalid characters may be replaced.
- Default limits are 500 opened files and 256 MiB of cumulative file sizes. Files that exceed the remaining budget are skipped. `analyze` accepts keyword arguments `max_files`, `max_bytes` and `max_events` from Python.
- Records are bounded to 8,192 characters. The event preview retains up to 3,000 records in discovery order, then sorts them by UTC time. Matching continues beyond that preview. Each finding shows up to eight evidence samples. SQL correlation and duplicate tracking each retain up to 10,000 entries. Large or truncated inputs can hide evidence. Split them by coherent incident windows.
- Inclusive start and end filters exclude undated records. Snapshot checks remain in the report. Displayed timestamps use second precision.
- Inspect `stats` in findings.json for skipped logs, truncation, unmatched records, filtered events and undated records. The truncation count includes preview overflow. A quiet result can reflect incomplete input.

## Add a rule

Copy rules/repo.yaml to a new file in rules. Use a unique ID. Each .yaml file contains one UTF-8 JSON object, a restricted YAML subset parsed with Python's json.loads. Use double quotes and omit comments. Only install rules you trust.

| Key | Meaning |
| --- | --- |
| any | At least one case-insensitive substring must occur. |
| requires | Every term must occur in that record. An empty list adds no restriction. |
| exclude | Any matching term suppresses that text match. |
| check | Exact health check name. A failed match is an independent trigger. Set to an empty string for text-only rules. |
| severity | critical, warning or info |
| cause, steps, verify | Explain uncertainty, give safe checks and define a recovery test. |
| references | Supply official links for the underlying behavior. Generic platform references provide context for the heuristic. |
| component, category, versions, description, confidence | Descriptive metadata. Component and version do not restrict matching. Confidence logic lives in Python. |

For example, try adding a **synthetic** repository phrase to the existing rule in a local branch. Create a temporary log with that phrase, another line prefixed by `resolved:`, and an unrelated baseline. Run the analyzer without a health file. Expect exactly one matching record. Add a test in tests/test_engine.py before widening the phrase. Verify the wording against authorized, sanitized lab evidence before presenting a rule as field-tested.

## Extend the parser

For a new .log source, map its lowercase filename prefix in COMPONENTS. Add one test for a dated record, one for a malformed line, one for a rotated file and one for redaction. For a different timestamp layout, add an explicit parser and test time-zone conversion. Avoid guessing whether a date means day/month or month/day. Run the full test suite before considering a release.

## Source context

- [Trellix server log roles and locations](https://docs.trellix.com/docs/server-logs)
- [Trellix agent-server communication](https://docs.trellix.com/docs/how-agent-server-communication-works)
- [Microsoft connection and command timeouts](https://learn.microsoft.com/en-us/troubleshoot/sql/database-engine/connect/timeout-expired-error)
- [Microsoft query timeout troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/sql/database-engine/performance/troubleshoot-query-timeouts)

The literal phrases, confidence thresholds and fixture lines are engineering heuristics. Local tests check implementation behavior. Validate actual log formats in an authorized ePO lab.
