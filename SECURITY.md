# Handling evidence

Use only authorized, local, stable copies in a directory with restrictive ACLs. Never point at a drive root, live rotating directory, mapped share, untrusted links or a writable directory shared with other users. Keep customer files outside Git. Ignore patterns are only a convenience.

The collector writes a new JSON snapshot. Supplying a SQL host can trigger name resolution and an optional TCP connection. Omit the host for local-only collection. No credentials are needed by the analyzer. Do not supply database passwords, private keys or exported credentials.

Redaction is best effort. Filenames, identifiers, personal information, unusual secrets, inventory values and raw snapshot diffs may survive. Treat every generated artifact, screenshot, export and terminal transcript as confidential. Review locally and share only synthetic examples. The report is self-contained and includes its dataset. Open only trusted HTML and use a text viewer for untrusted CSV.

Use trusted rules and trusted JSON produced by this tool. Verify provenance and size before importing. Limit access to the case directory, remove temporary copies according to your retention policy and keep originals intact.

Report sensitive issues privately to the repository maintainer through GitHub private vulnerability reporting when enabled. Use a minimal synthetic reproduction. Never attach customer logs to a public issue.

## DLP data boundary

Use only the dedicated `dlp` command and the unmodified JSON from Collect-Dlp.ps1. The DLP parser accepts two service status fields, rejects extra data and does not connect to ePO. The three manual inputs are limited to pass, fail and unknown. The report reflects supplied observations. It cannot authenticate the observer or establish when or where a snapshot was taken.

Never place raw DLP logs, captured content, screenshots of incidents, incident exports or attachments under the general `analyze` directory. That command can store excerpts from every matching log, even lines that do not trigger findings. Store DLP evidence separately in an access-controlled location. Use a local fixed drive without linked directories or sync clients. The generic collector's optional SQL probe is separate from the DLP collector.
