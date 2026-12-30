#requires -Version 5.1
<#
.SYNOPSIS
Collect local ePO triage facts. Only the new output file is written.
.DESCRIPTION
Use exact service names and a local installation directory. Optional SQL probe
performs a host lookup and a TCP handshake only. See docs/windows.md.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = '.\health.json',
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$')][string]$SqlHost,
    [ValidateRange(1,65535)][int]$SqlPort,
    [ValidatePattern('^[A-Za-z]:\\')][string]$InstallDir,
    [string[]]$ServiceName = @(),
    [ValidatePattern('^[0-9a-fA-F]{40}$')][string]$CertificateThumbprint,
    [ValidateRange(1,99)][int]$MinimumFreePercent = 10,
    [ValidateRange(1,100000)][int]$QueueLimit = 1000,
    [ValidateRange(250,15000)][int]$TimeoutMs = 3000
)
# Dot-source to load the function for offline fixture tests without collecting anything.
function Assert-LocalFolder([string]$path) {
    $folder = [IO.DirectoryInfo]::new($path)
    while ($folder) {
        if (!$folder.Exists -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Use an existing local folder without junctions or symbolic links.'
        }
        $folder = $folder.Parent
    }
}

function Get-EpoSnapshot {
    param(
        [string]$SystemDrive = $env:SystemDrive,
        [string]$SqlHost, [int]$SqlPort, [string]$InstallDir,
        [string[]]$ServiceName = @(), [string]$CertificateThumbprint,
        [int]$MinimumFreePercent = 10, [int]$QueueLimit = 1000, [int]$TimeoutMs = 3000
    )
    $ErrorActionPreference = 'Stop'
    $inventory = [ordered]@{
        hostname = $env:COMPUTERNAME
        observedUtc = [DateTime]::UtcNow.ToString('o')
        timeZone = [TimeZoneInfo]::Local.Id
        localOffset = [DateTimeOffset]::Now.Offset.ToString()
        installDirectory = $InstallDir
        sqlHost = $SqlHost
        sqlPort = $SqlPort
        minimumFreePercent = $MinimumFreePercent
        queueLimit = $QueueLimit
    }
    $checks = [ordered]@{}
    function Set-Observation {
        param([string]$Name, [ValidateSet('pass','fail','unknown')][string]$Status, [string]$Detail)
        $checks[$Name] = [ordered]@{name=$Name; status=$Status; detail=$Detail}
    }
    foreach ($key in 'sql_connectivity','dns','disk','certificate','service','time','backlog','repository','agent','sql_auth') {
        Set-Observation $key unknown 'No target supplied or manual verification required.'
    }
    # Keep failed inventory queries visible without recording raw exceptions.
    try {
        $os = Get-CimInstance Win32_OperatingSystem
        if ($null -eq $os) { throw 'No operating system data' }
        $inventory.os = $os.Caption
        $inventory.build = $os.BuildNumber
        if ($null -ne $os.FreePhysicalMemory) { $inventory.freeMemoryMB = [math]::Round($os.FreePhysicalMemory / 1024) }
        if ($null -ne $os.TotalVisibleMemorySize) { $inventory.totalMemoryMB = [math]::Round($os.TotalVisibleMemorySize / 1024) }
    } catch { $inventory.os = 'Unavailable' }
    try {
        $inventory.cpuLoadPercent = (Get-CimInstance Win32_Processor |
            Measure-Object -Property LoadPercentage -Average).Average
    } catch { $inventory.cpuLoadPercent = $null }

    try {
        $freeByDrive = @{}
        $drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' |
            Where-Object { $_.Size -gt 0 -and $null -ne $_.FreeSpace } |
            Sort-Object DeviceID | ForEach-Object {
                $freeByDrive[$_.DeviceID] = 100.0 * $_.FreeSpace / $_.Size
                [ordered]@{ drive=$_.DeviceID; freeGB=[math]::Round($_.FreeSpace / 1073741824,2)
                    freePercent=[math]::Round(100.0 * $_.FreeSpace / $_.Size,2) }
            })
        $inventory.disks = $drives
        $volume = $SystemDrive
        if ($InstallDir) { $volume = $InstallDir.Substring(0,2) }
        $selected = $drives | Where-Object { $_.drive -eq $volume }
        if (!$selected) { throw 'Missing volume' }
        $state = 'pass'
        if ($freeByDrive[$volume] -lt $MinimumFreePercent) { $state = 'fail' }
        Set-Observation disk $state "$volume $($selected.freePercent)% free (rounded). Threshold $MinimumFreePercent%."
    } catch { Set-Observation disk unknown 'Cannot read the selected volume.' }

    try {
        $all = @(Get-CimInstance Win32_Service)
        $selected = @($all | Where-Object { $_.Name -in $ServiceName -or
            $_.DisplayName -match 'Trellix|McAfee|ePolicy Orchestrator' } |
            Sort-Object Name | Select-Object -Property @('Name','DisplayName','State','StartMode'))
        $inventory.services = $selected
        $expected = @($selected | Where-Object { $_.Name -in $ServiceName })
        $missing = @($ServiceName | Where-Object { $_ -notin $expected.Name })
        $down = @($expected | Where-Object { $_.State -ne 'Running' })
        if ($down.Count) {
            Set-Observation service fail "Expected services not running: $($down.Name -join ', '). Unresolved: $($missing -join ', ')."
        } elseif ($missing.Count) {
            Set-Observation service unknown "Names not found: $($missing -join ', ')."
        } elseif ($expected.Count) {
            Set-Observation service pass 'All explicitly selected services are running.'
        }
        $clock = $all | Where-Object { $_.Name -eq 'W32Time' }
        Set-Observation time unknown "W32Time state: $($clock.State). Verify clock offset independently."
    } catch { Set-Observation service unknown 'Cannot enumerate local services.' }

    try {
        $roots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
        $inventory.products = @(foreach ($root in $roots) {
            if (Test-Path -LiteralPath $root) {
                Get-ItemProperty -Path "$root\*" -Name @('DisplayName','DisplayVersion') -ErrorAction SilentlyContinue |
                    Where-Object { $_.DisplayName -match 'Trellix|McAfee|ePolicy Orchestrator' } |
                    Select-Object -Property @('DisplayName','DisplayVersion')
            }
        })
    } catch { $inventory.products = 'Unavailable' }

    if ($InstallDir) {
        try {
            $folder = Join-Path $InstallDir 'DB\Events'
            Assert-LocalFolder $folder
            $count = 0
            foreach ($file in [IO.Directory]::EnumerateFiles($folder)) {
                $count++
                if ($count -ge $QueueLimit) { break }
            }
            $inventory.queueCountCapped = $count
            if ($count -ge $QueueLimit) {
                Set-Observation backlog fail "At least $QueueLimit event files. Repeat the count to verify persistence."
            } else {
                Set-Observation backlog pass "$count files in DB\Events, below local threshold $QueueLimit."
            }
        } catch { Set-Observation backlog unknown 'DB\Events absent or inaccessible.' }
    }
    if ($CertificateThumbprint) {
        try {
            $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$CertificateThumbprint"
            $inventory.certificateExpiryUtc = $cert.NotAfter.ToUniversalTime().ToString('o')
            $now = Get-Date
            $status = 'pass'
            if ($now -lt $cert.NotBefore -or $now -gt $cert.NotAfter) { $status = 'fail' }
            Set-Observation certificate $status "Selected certificate validity window $($cert.NotBefore.ToString('s')) to $($cert.NotAfter.ToString('s')) local."
        } catch { Set-Observation certificate unknown 'Selected certificate unavailable in LocalMachine\My.' }
    }
    if ($SqlHost) {
        $addresses = @()
        $ip = $null
        if ([Net.IPAddress]::TryParse($SqlHost,[ref]$ip)) {
            $addresses = @($ip)
            Set-Observation dns unknown 'Literal address supplied. No name resolution requested.'
        } else {
            try {
                $addresses = @([Net.Dns]::GetHostAddresses($SqlHost))
                if (!$addresses.Count) { throw 'No address' }
                Set-Observation dns pass 'Configured SQL name resolved through the OS resolver.'
            } catch { Set-Observation dns fail 'Configured SQL name lookup failed.' }
        }
        if ($addresses.Count -and $SqlPort) {
            $inventory.observedUtc = [DateTime]::UtcNow.ToString('o')
            $client = $null
            try {
                $client = [Net.Sockets.TcpClient]::new($addresses[0].AddressFamily)
                $pending = $client.ConnectAsync($addresses[0],$SqlPort)
                if (!$pending.Wait($TimeoutMs)) { throw 'Timeout' }
                Set-Observation sql_connectivity pass "TCP $SqlPort reachable on first resolved address. SQL login untested."
            } catch {
                Set-Observation sql_connectivity fail "TCP $SqlPort probe failed on first address. Check routing and listener."
            } finally { if ($client) { $client.Close() } }
        }
    }
    try {
        $inventory.recentEvents = @(Get-WinEvent -FilterHashtable @{
            LogName=@('Application','System'); Level=@(1,2,3); StartTime=(Get-Date).AddHours(-24)
        } -MaxEvents 500 | Where-Object {
            $_.ProviderName -match 'Trellix|McAfee|ePolicy|MSSQL|Schannel|Service Control Manager|Time-Service'
        } | Select-Object -First 40 -Property @('ProviderName','Id','Level',
            @{Name='utc';Expression={$_.TimeCreated.ToUniversalTime().ToString('o')}}))
    } catch { $inventory.recentEvents = 'No matches or inaccessible' }

    return [ordered]@{checks=@($checks.Values); inventory=$inventory}
}

if ($MyInvocation.InvocationName -eq '.') { return }
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run this collector on Windows.' }
if ($SqlPort -and !$SqlHost) { throw 'Specify -SqlHost with -SqlPort.' }
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ($target -notmatch '^[A-Za-z]:\\' -or [IO.Path]::GetExtension($target) -ne '.json' -or
    ([IO.DriveInfo]::new($target.Substring(0,3))).DriveType -ne 'Fixed' -or
    $target.Substring(2).Contains(':')) { throw 'Choose a local fixed-drive JSON path.' }
if ($InstallDir -and ([IO.DriveInfo]::new($InstallDir.Substring(0,3))).DriveType -ne 'Fixed') {
    throw 'Select a local fixed drive for the installation.'
}
Assert-LocalFolder ([IO.Path]::GetDirectoryName($target))
if ($InstallDir) { Assert-LocalFolder $InstallDir }
$settings = @{
    SqlHost = $SqlHost
    SqlPort = $SqlPort
    InstallDir = $InstallDir
    ServiceName = $ServiceName
    CertificateThumbprint = $CertificateThumbprint
    MinimumFreePercent = $MinimumFreePercent
    QueueLimit = $QueueLimit
    TimeoutMs = $TimeoutMs
}
$json = Get-EpoSnapshot @settings | ConvertTo-Json -Depth 8
$bytes = [Text.Encoding]::UTF8.GetBytes($json)
$stream = [IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
Write-Output "Wrote $target"
