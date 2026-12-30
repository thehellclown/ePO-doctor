# Offline setup and troubleshooting

## Runtime

Install an approved Python 3.11+ distribution or transfer the verified installer through your organization's offline process. Move the extracted project intact. There are zero runtime pip dependencies. Use a local, writable directory for output. Keep examples and rules beside the Python package. Open a local report with JavaScript enabled. The analyzer makes no network calls. Documentation links require connectivity if opened.

## Optional Windows build

On a connected, approved Windows build machine with matching Python and architecture, use a clean virtual environment and reviewed PyInstaller 6.x. For an isolated build, transfer an approved wheelhouse for that environment and install with `python -m pip install --no-index --find-links .\wheelhouse pyinstaller`. The build itself is unverified in this preview.

```powershell
python -m PyInstaller --onedir --name epo-doctor --add-data "rules:rules" --add-data "examples:examples" launcher.py
.\dist\epo-doctor\epo-doctor.exe demo --out output-packaged
```

Keep the whole dist/epo-doctor folder together. Copy windows/Collect.ps1 separately if needed. Compare results with Python before distributing. Follow local signing and change procedures.

## Case catalog

| Demo | Investigation |
|---|---|
| healthy | Reference without injected failures |
| sql-down | SQL endpoint timeout |
| sql-auth | Login failure |
| expired-cert | Certificate validity |
| agent | Agent communication |
| backlog | Event processing queue |
| repository | Repository update failure |
| disk | Exhausted data volume |
| dns | Name resolution failure |
| multi | SQL timeout across components plus backlog and agent failure |

Run `python -m epodoctor demo dns --out output-dns` and substitute any name above. Each example's expected.json is a list of rule IDs. Tests compare log-only and combined results. Synthetic baseline messages describe fictional observations. They do not reproduce vendor log grammar.

## When something looks wrong

| Symptom | First check |
|---|---|
| No module named epodoctor | Open the folder containing README.md before running Python. |
| No findings | Review stats.files, skipped and unmatched in findings.json. Check filename suffixes and actual message wording. |
| Wrong component | Preserve the original filename prefix and review COMPONENTS. |
| Missing times | Compare the actual date format to STAMP. Confirm UTC offset. |
| SQL confidence lower than expected | Check distinct components, timestamps, clock failure, and the snapshot observation time. |
| Script blocked | Review script signing and permissions with the Windows administrator. |
| Blank report | Extract the archive first. Use a local browser that allows the embedded script. |
| Output exists | Set --out to a new directory. |


## Check the installation without ePO

Run `py -3 -m epodoctor selftest` from the extracted directory. It processes each case with and without its snapshot, compares rule IDs, checks SQL confidence in the multi case and renders both reports in memory. A missing or altered fixture can cause a nonzero exit. The test never calls PowerShell or connects to a server.

For optional UI checks, install Playwright and its Chromium browser in a separate development environment. From the project directory, run `python -m tools.check_ui`. Set CHROMIUM_PATH to use an existing compatible Chromium executable. These dependencies are only needed for browser testing.

## Private cases and encrypted reports

On Windows PowerShell 5.1, create a new case directory under a trusted, existing local NTFS parent. No elevated access or machine-wide permission changes are required under a writable parent.

```powershell
.\windows\New-PrivateCase.ps1 -Path C:\Cases\case01
.\windows\Collect.ps1 -OutputPath C:\Cases\case01\health.json
```

Install the optional reviewed encryption dependencies on a connected build machine. For an isolated deployment, transfer its matching wheelhouse through your approved process and install with pip --no-index --find-links. The core analyzer does not need the dependency.

```powershell
py -3 -m pip install -r requirements-encryption.txt
py -3 -m epodoctor demo --encrypt --out output-encrypted
py -3 -m epodoctor decrypt --input output-encrypted/report.epoenc --out output-decrypted
```

For a real case, use analyze --input with --encrypt. Add --matched-only to omit unmatched log records from the event preview. Matching evidence can still include sensitive details. Encryption also works with dlp and report. The encrypted bundle has no standalone HTML until you decrypt it. Never share actual reports or decrypted evidence publicly.
