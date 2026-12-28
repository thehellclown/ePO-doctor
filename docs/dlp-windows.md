# DLP Endpoint on Windows

This optional check runs on the endpoint where DLP is expected. Running it on an ePO server checks only that server's local service registration.

Use an authorized account and a private folder on a fixed local drive. From the extracted project directory in Windows PowerShell 5.1, run the following with an existing output folder. Use a new filename each time. Keep the snapshot outside source control.

```powershell
.\windows\Collect-Dlp.ps1 -OutputPath C:\Cases\01\dlp.json
```

The collector requests only Name and State from the local Win32_Service class for the two service names documented in the [Trellix 11.10 Update 1 release notes](https://docs.trellix.com/data-and-email/docs/trellix-data-loss-prevention-endpoint-windows-1110-update-1). It recognizes TrellixDLPAgentService and the older McAfeeDLPAgentService. It never starts or stops a service. The only output is a new JSON file with two check names and their statuses.

| Local observation | dlp_install | dlp_service |
|---|---|---|
| One known registration, running | pass | pass |
| One known registration, stopped or paused | pass | fail |
| One known registration, transitional or unclear state | pass | unknown |
| Neither name, both names, or inaccessible inventory | unknown | unknown |

Registration can remain after an incomplete installation. A running service alone cannot establish that drivers, policy enforcement or reporting work. The collector reads no incidents, logs, evidence files, policy contents or user data. Keep endpoint and observation time in your separate private case record because the snapshot contains neither.

For an unknown result, check local visibility, deployment version and expected service name before drawing conclusions. For a service failure, verify current status with the endpoint owner and follow your change procedure. Use [Trellix agent status guidance](https://docs.trellix.com/data-and-email/docs/checking-the-agent-status-1) for component and driver checks. Verify the assigned policy and last communication in your authorized management tools separately.

## Offline tests

Run `./windows/Test-Dlp.ps1` in PowerShell. It substitutes service records for the Windows query and checks ten cases including missing, ambiguous and denied results. The fixture tests exercise status mapping and JSON fields. Windows PowerShell 5.1, file creation on a Windows drive and a live DLP client still require validation.

## Review an authorized test

Run the collector first as shown above, then open the service-only report.

```powershell
py -3 -m epodoctor dlp --input C:\Cases\01\dlp.json --out C:\Cases\01\service
Start-Process C:\Cases\01\service\report.html
```

Use the following example only if you observed a matching revision, the intended action and a missing expected incident. Leave any unverified option out. Its status defaults to unknown.

```powershell
py -3 -m epodoctor dlp --input C:\Cases\01\dlp.json --revision pass --action pass --receipt fail --out C:\Cases\01\review
```

| Option | What to verify |
|---|---|
| --revision | Compare the revision on the ePO DLP Policy Manager Policy Assignment tab with the same policy on the Windows client Tasks tab. |
| --action | Compare the expected rule action with what happened in one approved test using fictional content. An expected monitor-only action can pass. |
| --receipt | Check DLP Incident Manager for that specific expected incident after the agreed reporting window. Use unknown if reporting is disabled, the window is open or you lack access. |

Pass means you observed the expected result. Fail means you observed a discrepancy. Use the same endpoint and test window throughout. The tool does not run a policy test, generate a violation or retrieve incident details. Confirm timestamps and identity separately. Recollect if observations conflict. The HTML demo switches among seven fictional cases. Its findings.json describes only the case selected on the command line.

[Trellix policy revisions](https://docs.trellix.com/data-and-email/docs/understanding-revision-numbers-2) · [Trellix DLP Incident Manager and DLP Operations](https://docs.trellix.com/data-and-email/docs/dlp-incident-manager-dlp-operations-2)
