# Windows collection and migration review

Run from the repository root on the ePO server with **64-bit Windows PowerShell 5.1** and an ordinary account first. Use an approved, trusted directory on a local fixed drive without junctions, mapped shares or sync clients. Protect its ACLs. The collector creates a new UTF-8 JSON file and refuses to overwrite one. It never changes the services, database or policy. Respect your organization's script signing requirements.

## First snapshot

```powershell
.\windows\Collect.ps1 -OutputPath .\baseline.json
$baseline = Get-Content -LiteralPath .\baseline.json -Raw -Encoding UTF8 | ConvertFrom-Json
$baseline.inventory.services | Format-Table
$baseline.checks | Format-Table -Wrap
```

Find the **Name** values for the expected, active components on this role. Service display names containing Trellix, McAfee or ePolicy Orchestrator are discovery hints. Confirm exact names in Services and account for passive cluster members. Specify only services expected to run. Use the actual SQL listener port from the deployment record. The example port and host below are placeholders.

```powershell
$settings = @{
    SqlHost = 'sql.lab.example'
    SqlPort = 1433
    InstallDir = 'C:\Program Files (x86)\McAfee\ePolicy Orchestrator'
    ServiceName = @('ReplaceWithExactLocalServiceName')
    MinimumFreePercent = 10
    QueueLimit = 1000
}
.\windows\Collect.ps1 @settings -OutputPath .\before.json
# After the approved change, repeat on the same role, adjusting legitimate target changes.
.\windows\Collect.ps1 @settings -OutputPath .\after.json
```

## What the results establish

- **Connectivity** uses the OS resolver for an explicit IPv4 address or hostname (no IPv6 literal syntax). Literal IPs skip DNS. A hostname can resolve through cache or hosts. Only the first address gets a single TCP handshake when a port is supplied. The default timeout of 3 seconds applies to TCP alone. A timeout can also reflect local restrictions. No SQL credentials, instance discovery or queries are involved.
- **Disk** uses the drive letter of the installation path or the system drive by default. Check mounted folders and database volumes separately. Free space below 10% triggers the default heuristic. Adjust it to local needs.
- **Queue** counts immediate files in the installation's DB\\Events directory, stopping at the local threshold. The 1,000-file default is a triage heuristic. Repeat after a normal processing interval and compare with Event Parser logs before concluding that processing has stopped.
- **Certificate** requires an explicit 40-character SHA-1 thumbprint without spaces via `-CertificateThumbprint`. Only dates of that public certificate in LocalMachine\\My are checked. Independently verify active ePO bindings, Java keystores, hostname and trust. No private keys are exported.
- **Time** records timezone, offset and W32Time state. Verify actual skew against an approved clock. Time, agent check-in, repository health and SQL authentication remain unknown pending independent evidence. A stopped expected service is a failure. Unresolved names alone produce unknown.
- **Inventory** includes OS, memory, CPU, service startup modes and best-effort installed program versions. Event metadata covers up to 40 selected provider matches among the last 500 warning or worse Application/System events within 24 hours. Event messages and service command lines are omitted. Empty or inaccessible results do not establish absence of errors.

## Access and privacy

No mandatory elevation. Local CIM, registry, service and public certificate access depend on local ACLs. Event Log Readers membership or narrowly delegated rights may be necessary for event metadata. The installation's event directory requires list permission. Have an authorized administrator run restricted checks when required. Denied or absent data can yield unknown, empty or partial results. The optional TCP handshake and OS resolver can generate network activity. Default operation uses local queries only. Hostnames, paths, software versions and service names are sensitive. Keep snapshots and derived reports private. Publish synthetic material only.

## Run without an ePO lab

From the project root, run the first command on Linux with PowerShell 7 or the second on Windows with Windows PowerShell 5.1.

```powershell
pwsh -NoProfile -File ./windows/Test-Collector.ps1
powershell.exe -NoProfile -File .\windows\Test-Collector.ps1 -WindowsSmoke
```

The fixture test mocks Windows providers. It checks JSON structure, an expired certificate, a denied event query, missing memory data, running and stopped services, missing service names and disk space just below and exactly at a threshold. The displayed percentage is rounded, but the decision uses the original value. Dot-sourcing Collect.ps1 only loads the function for these tests. Execute the script normally for a real snapshot.

The Windows smoke test also runs the Windows collector against a temporary directory with one fake event. It verifies queue detection and refuses to overwrite a previous snapshot. Temporary files are removed afterward. Neither command supplies a SQL target. GitHub Actions runs both paths on their respective platforms. These checks cannot confirm real Trellix service names, log formats or database availability.

## Lab validation checklist

- [ ] Run the local command as an ordinary user. Inspect the ten check names, statuses and missing data. Verify a second run to the same path refuses to overwrite.
- [ ] Compare OS, disk, services and startup modes with Windows tools. Validate missing or inaccessible test locations return unknown.
- [ ] Compare a known lab SQL target and an approved closed test port. Verify that TCP success leaves SQL authentication unknown.
- [ ] Confirm certificate dates against the local certificate console. Compare event counts with the directory at the same time.
- [ ] Repeat with approved additional rights if required. Inspect JSON for sensitive identifiers before local analysis.
- [ ] Analyze alongside logs from the same server and time window. Verify findings manually and document the tested product build.

## Migration sign-off

Compare before and after snapshots using the same collector settings. Review intended host, version, service, listener, certificate and disk changes. Timestamps and load vary naturally. Independently record ePO build and extension compatibility, SQL version and database size, tested recovery and backup evidence, service account permissions, active certificates, console access, agent check-in, event ingestion and repository tests. A clean snapshot cannot authorize migration.

## References

- [Trellix event processing guidance](https://docs.trellix.com/docs/check-event-processing-best-practice)
- [Trellix server logs](https://docs.trellix.com/docs/server-logs)
- [Microsoft Get-CimInstance](https://learn.microsoft.com/powershell/module/cimcmdlets/get-ciminstance?view=powershell-5.1)
- [Microsoft Get-WinEvent](https://learn.microsoft.com/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1)
