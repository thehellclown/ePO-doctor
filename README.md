# ePO Doctor

When I troubleshoot Trellix ePO, I usually have a few logs open at the same time. If I see a SQL timeout in Orion.log, I want to know what the Event Parser was doing at that point and if the ePO server could reach SQL.

I wrote this tool to put those checks in one report. You can run it offline with just the logs. If you also have access to the Windows server, you can collect a health snapshot with PowerShell.

**Preview with synthetic data.** Windows, ePO and DLP Endpoint validation is pending. Use the example files to review how it works.

## Check DLP Endpoint

A running service is the first thing I’d check. I’d still want to know if the endpoint has the policy I assigned, what happened during the test and whether I can see the incident in ePO.

Open [the interactive example](examples/dlp.html) locally or generate it in PowerShell with Python 3.11 or later.

```powershell
py -3 -m epodoctor dlp --demo
Start-Process .\output-dlp\report.html
```

Switch from **Service only** to **Missing incident**. In the second case, the expected action occurred and reporting still needs investigation.

![Synthetic DLP service check with three manual checks pending](docs/dlp.png)

The [DLP collector](docs/dlp-windows.md) returns only registration and service status. You supply the other three observations. Keep raw DLP logs, attachments and exports out of the general analyzer.

## Run the ePO example

From the project folder, run the following in PowerShell with Python 3.11 or later. There’s nothing to install with pip.

```powershell
py -3 -m epodoctor selftest
py -3 -m epodoctor demo
Start-Process .\output\report.html
```

The self-test runs ten synthetic cases twice, first with the logs alone and then with the Windows checks. You can run it without an ePO server.

In the demo, Orion logs a SQL timeout at 08:42. The Event Parser reports the same issue 20 seconds later. The TCP check at 08:44 fails.

![SQL timeouts in Orion and Event Parser with the TCP check underneath](docs/multi.png)

I’d first check which SQL instance and port ePO is configured to use. Then I’d check if SQL is listening on that port and test the connection from the ePO server. The timeout alone doesn’t tell me if the firewall blocked it.

To see what changes when the connection works but the login fails, run `py -3 -m epodoctor demo sql-auth --out output-login`.

## Use your own logs

Copy logs from the same incident into a local folder. Keep the original filenames so the parser can identify each component. Use a new output folder for each run.

```powershell
py -3 -m epodoctor analyze --input C:\Cases\01\logs --out C:\Cases\01\report
```

To include server checks, follow the [Windows collector instructions](docs/windows.md) and add `--health C:\Cases\01\health.json` to the command. Use the actual SQL host and port from your environment.

The report includes excerpts and source lines. Keep it with the original case files. Review [what gets collected](SECURITY.md) before sharing anything.

## What I’ve tested

I’ve tested the parser against ten synthetic cases. I still need to validate the log formats and the PowerShell collector in a Windows lab running ePO 5.10. The rules use text matches. A clean report can also mean the parser didn’t recognize the error.

Only the SQL connectivity rule currently compares timestamps across components. Timestamps without an offset are treated as UTC.

Run the tests with `py -3 -m unittest discover -v`.

[Rules and parser limits](docs/engine.md) · [Example cases and troubleshooting](docs/operations.md) · [Windows and migration checks](docs/windows.md)

[Release decision and pilot checklist](docs/rollout-review.md)

Independent project by Noam Levi, developed with AI assistance. No affiliation with Trellix.

## Protect report files

New report files use private permissions. Use `--encrypt` with the optional encryption dependency to keep the HTML and JSON in one authenticated, passphrase-protected bundle. See [private cases and encrypted reports](docs/operations.md#private-cases-and-encrypted-reports). This does not modify original logs, existing ACLs or machine security settings.
