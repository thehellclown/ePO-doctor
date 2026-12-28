#requires -Version 5.1
# Mocked service inventory only. No product, service or network access.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'Collect-Dlp.ps1')

function Test-DlpCase($Names, $ServiceState, $ExpectedInstall, $ExpectedState) {
    function Get-CimInstance($ClassName, $Filter, $Property, $ErrorAction) {
        if ($ClassName -ne 'Win32_Service' -or ($Property -join ',') -ne 'Name,State' -or
            $Filter -ne "Name='TrellixDLPAgentService' OR Name='McAfeeDLPAgentService'") {
            throw 'Unexpected query'
        }
        if ($ServiceState -eq 'Denied') { throw 'SensitiveFixtureError' }
        foreach ($id in $Names) {
            [pscustomobject]@{Name=$id;State=$ServiceState;Other='SensitiveFixtureData'}
        }
    }
    $raw = Get-DlpSnapshot | ConvertTo-Json -Depth 4
    $obj = $raw | ConvertFrom-Json
    if ($raw -match 'SensitiveFixture|TrellixDLPAgentService|McAfeeDLPAgentService' -or
        ($obj.PSObject.Properties.Name -join ',') -ne 'checks' -or
        ($obj.checks.name -join ',') -ne 'dlp_install,dlp_service' -or
        $obj.checks[0].status -ne $ExpectedInstall -or $obj.checks[1].status -ne $ExpectedState) {
        throw "Unexpected output for $ServiceState"
    }
    foreach ($row in $obj.checks) {
        if (($row.PSObject.Properties.Name -join ',') -ne 'name,status') {
            throw 'Unexpected row shape'
        }
    }
}
$newName = 'TrellixDLPAgentService'
$oldName = 'McAfeeDLPAgentService'
Test-DlpCase $newName Running pass pass
Test-DlpCase $oldName Running pass pass
Test-DlpCase $oldName Stopped pass fail
Test-DlpCase $newName Paused pass fail
Test-DlpCase $newName 'Start Pending' pass unknown
Test-DlpCase $newName SensitiveFixtureStatus pass unknown
Test-DlpCase @($newName,$oldName) Running unknown unknown
Test-DlpCase 'UnexpectedService' Running unknown unknown
Test-DlpCase @() Missing unknown unknown
Test-DlpCase @() Denied unknown unknown
Write-Output '10 mocked DLP collector cases passed.'
