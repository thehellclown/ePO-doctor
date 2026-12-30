#requires -Version 5.1
<#
Create a NEW local case folder with access for this user and LocalSystem.
Never modify ACLs on existing files, directories or system settings.
Run using Windows PowerShell 5.1 on a trusted parent directory.
#>
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Path)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or $PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1.' }
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
if ($target -notmatch '^[A-Za-z]:\\' -or $target.Substring(2).Contains(':')) { throw 'Choose a local fixed-drive folder.' }
$drive = [IO.DriveInfo]::new($target.Substring(0,3))
if ($drive.DriveType -ne 'Fixed' -or $drive.DriveFormat -ne 'NTFS') { throw 'Choose a local NTFS drive.' }
if (Test-Path -LiteralPath $target) { throw 'Choose a new folder.' }
$folder = [IO.DirectoryInfo]::new([IO.Path]::GetDirectoryName($target))
while ($folder) {
    if (!$folder.Exists -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Use an existing trusted parent without links.' }
    $folder = $folder.Parent
}
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
foreach ($principal in @($sid,$system)) {
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($principal,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
}
[IO.Directory]::CreateDirectory($target,$acl) | Out-Null
Write-Output 'Private case folder created. Store snapshots here. Protect originals separately.'
