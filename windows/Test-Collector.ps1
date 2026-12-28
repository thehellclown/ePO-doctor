#requires -Version 5.1
# Exercise the same collector function as Windows with local fixtures only.
param([switch]$WindowsSmoke)
$ErrorActionPreference = 'Stop'
$collector = Join-Path $PSScriptRoot 'Collect.ps1'
. $collector

function Assert-Check($Snapshot, $Name, $Status) {
    $rows = @($Snapshot.checks | Where-Object { $_.name -eq $Name })
    if ($rows.Count -ne 1 -or $rows[0].status -ne $Status) {
        throw "Expected $Name $Status. Observed $($rows.status) $($rows.detail)"
    }
}
function Assert-Contract($Snapshot) {
    if ($Snapshot.checks.Count -ne 10) { throw 'Unexpected check count' }
    foreach ($key in 'sql_connectivity','dns','disk','certificate','service','time','backlog','repository','agent','sql_auth') {
        $rows = @($Snapshot.checks | Where-Object { $_.name -eq $key })
        if ($rows.Count -ne 1 -or $rows[0].status -notin 'pass','fail','unknown' -or !$rows[0].detail) {
            throw "Invalid observation for $key"
        }
    }
    if (!$Snapshot.inventory.observedUtc) { throw 'Missing timestamp' }
}
function Test-Fixtures {
    # Local scope prevents the mocks from touching the optional live Windows smoke test.
    function Get-CimInstance($ClassName, $Filter) {
        switch ($ClassName) {
            'Win32_OperatingSystem' { [pscustomobject]@{Caption='Test OS'; BuildNumber='1'} }
            'Win32_Processor' { [pscustomobject]@{LoadPercentage=7} }
            'Win32_LogicalDisk' {
                [pscustomobject]@{DeviceID='C:'; Size=100000; FreeSpace=9999}
                [pscustomobject]@{DeviceID='D:'; Size=100000; FreeSpace=10000}
            }
            'Win32_Service' {
                [pscustomobject]@{Name='SvcA'; DisplayName='Test A'; State='Running'; StartMode='Auto'}
                [pscustomobject]@{Name='SvcB'; DisplayName='Test B'; State='Stopped'; StartMode='Manual'}
            }
        }
    }
    function Get-Item($LiteralPath) {
        [pscustomobject]@{NotBefore=(Get-Date).AddDays(-14); NotAfter=(Get-Date).AddDays(-1)}
    }
    function Get-WinEvent { throw 'Denied' }
    function Test-Path { return $false }
    $a = Get-EpoSnapshot -SystemDrive 'C:' -ServiceName SvcA -CertificateThumbprint ('A' * 40)
    $json = $a | ConvertTo-Json -Depth 8
    $a = $json | ConvertFrom-Json
    Assert-Contract $a
    Assert-Check $a disk fail
    Assert-Check $a certificate fail
    Assert-Check $a service pass
    Assert-Check $a sql_connectivity unknown
    Assert-Check $a sql_auth unknown
    if ($a.inventory.recentEvents -ne 'No matches or inaccessible') { throw 'Event access failure not reported' }
    if ($null -ne $a.inventory.freeMemoryMB) { throw 'Missing free memory should not become zero' }
    $b = Get-EpoSnapshot -SystemDrive 'D:' -ServiceName SvcB,Missing
    Assert-Check $b disk pass
    Assert-Check $b service fail
    Assert-Check $b certificate unknown
    $c = Get-EpoSnapshot -SystemDrive 'X:' -ServiceName Missing
    Assert-Check $c disk unknown
    Assert-Check $c service unknown
    Write-Output 'Mocked collector checks passed.'
}
Test-Fixtures

if ($WindowsSmoke) {
    if ($env:OS -ne 'Windows_NT') { throw 'The smoke test needs a Windows host.' }
    $temp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
    $queue = Join-Path $temp 'DB\Events'
    $out = Join-Path $temp 'health.json'
    [void][IO.Directory]::CreateDirectory($queue)
    try {
        [IO.File]::WriteAllText((Join-Path $queue 'test.xml'), '<test/>')
        & $collector -OutputPath $out -InstallDir $temp -QueueLimit 1
        $before = [IO.File]::ReadAllText($out)
        $snapshot = $before | ConvertFrom-Json
        Assert-Contract $snapshot
        Assert-Check $snapshot backlog fail
        Assert-Check $snapshot sql_connectivity unknown
        Assert-Check $snapshot sql_auth unknown
        if ($snapshot.inventory.queueCountCapped -ne 1) { throw 'Queue count mismatch' }
        $refused = $false
        try { & $collector -OutputPath $out } catch { $refused = $true }
        if (!$refused -or $before -ne [IO.File]::ReadAllText($out)) { throw 'Existing output was not protected' }
        Write-Output 'Windows collector smoke test passed.'
    } finally { [IO.Directory]::Delete($temp, $true) }
}
