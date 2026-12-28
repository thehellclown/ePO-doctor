#requires -Version 5.1
# Optional local DLP Endpoint registration and service status only.
[CmdletBinding()]
param([string]$OutputPath = '.\dlp.json')

function Get-DlpSnapshot {
    $registration = 'unknown'
    $state = 'unknown'
    $filter = "Name='TrellixDLPAgentService' OR Name='McAfeeDLPAgentService'"
    try {
        $rows = @(Get-CimInstance -ClassName Win32_Service -Filter $filter -Property Name,State -ErrorAction Stop |
            Where-Object { $_.Name -in 'TrellixDLPAgentService','McAfeeDLPAgentService' })
        if ($rows.Count -eq 1) {
            $registration = 'pass'
            switch ([string]$rows[0].State) {
                'Running' { $state = 'pass' }
                'Stopped' { $state = 'fail' }
                'Paused'  { $state = 'fail' }
            }
        }
    } catch {
        $registration = 'unknown'
        $state = 'unknown'
    }
    [ordered]@{ checks = @(
        [ordered]@{name='dlp_install'; status=$registration}
        [ordered]@{name='dlp_service'; status=$state}
    ) }
}

if ($MyInvocation.InvocationName -eq '.') { return }
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run this collector on Windows.' }
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ($target -notmatch '^[A-Za-z]:\\' -or $target.Substring(2).Contains(':') -or
    [IO.Path]::GetExtension($target) -ne '.json' -or
    ([IO.DriveInfo]::new($target.Substring(0,3))).DriveType -ne 'Fixed') {
    throw 'Choose a JSON file on a local fixed drive.'
}
$folder = [IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($target))
while ($folder) {
    if (!$folder.Exists -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Use an existing folder without junctions or symbolic links.'
    }
    $folder = $folder.Parent
}
$bytes = [Text.Encoding]::UTF8.GetBytes((Get-DlpSnapshot | ConvertTo-Json -Depth 4))
$stream = [IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
