<#
.SYNOPSIS
Installs the Gantry service and desktop helper in a Windows guest.

.DESCRIPTION
Run 64-bit Windows PowerShell with administrator credentials inside a
writable template clone. Sign in as the standard local desktop account
first so that its registry hive is loaded. If the guest signs in
automatically, configure it to use that account.

Provide the native Windows service and desktop helper executables.
Both receive --boot-token-file with the same path. The Session 0
service runs as LocalSystem and must write a fresh cryptographically
random token before it opens the pipe on each start. It must preserve
the file ACL. The Session 1 helper starts at interactive sign-in
through the desktop user's HKCU Run key. The installer writes that
key through the user's loaded HKEY_USERS hive. The helper can read
the token and must wait for the service before the handshake.
The installer leaves the token file empty for the first boot.
If installation fails, discard the clone and retry on a fresh one.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ServiceExe,

    [Parameter(Mandatory)]
    [string] $DesktopHelperExe,

    [Parameter(Mandatory)]
    [string] $DesktopUser
)

#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'

if (-not [Environment]::Is64BitProcess) { throw 'Run 64-bit Windows PowerShell.' }
$desktop = Get-LocalUser -Name $DesktopUser
if ($desktop.Name -ine $DesktopUser -or -not $desktop.Enabled) {
    throw 'Select an enabled local desktop account.'
}
$desktopSid = $desktop.SID.Value
$administrators = Get-LocalGroupMember -SID 'S-1-5-32-544'
if ($administrators | Where-Object { $_.SID.Value -eq $desktopSid }) {
    throw 'Select a standard desktop account. The selected account is an administrator.'
}
$winlogon = Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if ($winlogon.GetValue('AutoAdminLogon') -eq '1') {
    $logonName = $winlogon.GetValue('DefaultUserName')
    $logonDomain = $winlogon.GetValue('DefaultDomainName')
    if ($logonName -ine $desktop.Name -or $logonDomain -notin $null, '', '.', $env:COMPUTERNAME) {
        throw 'Configure automatic sign-in for the selected desktop account or turn it off.'
    }
}
$hive = "Registry::HKEY_USERS\$desktopSid"
if (-not (Test-Path -LiteralPath $hive)) { throw "Sign in as $DesktopUser before installing." }

$sourceService = Get-Item -LiteralPath $ServiceExe
$sourceHelper = Get-Item -LiteralPath $DesktopHelperExe
foreach ($exe in @($sourceService, $sourceHelper)) {
    if ($exe -isnot [IO.FileInfo] -or $exe.Extension -ine '.exe') {
        throw "Expected a Windows executable at $exe."
    }
}
$installDir = Join-Path $env:ProgramFiles 'Gantry'
$bootDir = Join-Path $installDir 'Boot'
$tokenFile = Join-Path $bootDir 'token'
$service = Join-Path $installDir 'gantry-guest-service.exe'
$helper = Join-Path $installDir 'gantry-desktop-helper.exe'
$runKey = "$hive\Software\Microsoft\Windows\CurrentVersion\Run"

if (Test-Path -LiteralPath $installDir) { throw "The directory $installDir already exists." }
New-Item -ItemType Directory -Path $installDir | Out-Null
Copy-Item -LiteralPath $sourceService.FullName -Destination $service
Copy-Item -LiteralPath $sourceHelper.FullName -Destination $helper
New-Item -ItemType Directory -Path $bootDir | Out-Null
& icacls.exe $bootDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "*${desktopSid}:RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict access to the boot directory.' }
New-Item -ItemType File -Path $tokenFile | Out-Null
& icacls.exe $tokenFile /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' "*${desktopSid}:R" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Could not restrict access to the boot token.' }

$serviceCommand = '"{0}" --boot-token-file "{1}"' -f $service, $tokenFile
$helperCommand = '"{0}" --boot-token-file "{1}"' -f $helper, $tokenFile
$serviceOptions = @{
    Name = 'GantryGuestAgent'
    DisplayName = 'Gantry guest agent'
    BinaryPathName = $serviceCommand
    StartupType = 'Automatic'
}
New-Service @serviceOptions | Out-Null
if (-not (Test-Path -LiteralPath $runKey)) { New-Item -Path $runKey | Out-Null }
New-ItemProperty -LiteralPath $runKey -Name 'GantryDesktopHelper' -Value $helperCommand -PropertyType String | Out-Null

Write-Host 'Restart the guest to start the Gantry service and desktop helper.'
