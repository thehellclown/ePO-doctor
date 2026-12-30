# 0.4.0 (security hardening preview)

Restrictive output permissions, optional authenticated encryption, bounded input reads and local path checks. Added a private Windows case-folder helper and matched-only log preview. Live ePO validation still pending.

# 0.3.1

Public preview for GitHub. Single-issue examples retain only the relevant component log. The multi-component and healthy cases keep all five log sources. All ten scenarios and the seven DLP examples are included.

# 0.3.0

Optional Windows DLP Endpoint service check, seven interactive synthetic cases and three operator observations. Added strict status-only input validation, DLP tests and a separate rollout checklist. Live product validation is pending.

# 0.2.0

- Inspect matched source lines alongside each finding. Switch between findings without leaving the report.
- Run `python -m epodoctor selftest` without a server. It checks the ten synthetic scenarios with logs alone and with a snapshot.
- Filter common false positives such as configured timeouts and successful TCP connections. Prefer SQL evidence close to the failed port check.
- Handle split UTF-8 characters at the detection boundary and redact additional credential labels. Check reports manually before sharing.
- Reject duplicate checks in snapshot files. Compare raw disk space with the threshold before rounding and preserve missing memory readings.
- Add browser checks and PowerShell fixture tests. Live Windows and ePO validation are still pending.

# 0.1.1

Show the SQL log sources and elapsed time in the report. Open the first finding by default. Simplify the README and separate publishing notes from the project.

# 0.1.0 · Synthetic preview

Initial release with CLI, 20 heuristic rules, SQL correlation, Windows snapshot collector, migration review, interactive HTML and ten synthetic cases.

