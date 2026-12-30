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
If Windows OpenSSH Server is installed ($env:ProgramData\ssh\sshd_config),
the installer also prepends a managed hardening block using the 7
inbox-supported directives restricting sshd to IPv4 loopback
(127.0.0.1:22) with forwarding disabled, preserves file encoding and
ACLs, comments out other active ListenAddress/Port lines, audits Match
blocks across Include directives, and validates effective policy with
sshd.exe -T (restoring the original bytes on failure).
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

$sshdConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
if (Test-Path -LiteralPath $sshdConfig) {
    $beginMarker = '# BEGIN GANTRY SSH HARDENING'
    $endMarker = '# END GANTRY SSH HARDENING'
    $originalBytes = [System.IO.File]::ReadAllBytes($sshdConfig)
    $reader = [System.IO.StreamReader]::new($sshdConfig, [System.Text.UTF8Encoding]::new($false, $true), $true)
    $rawLines = New-Object 'System.Collections.Generic.List[string]'
    try {
        while ($null -ne ($entry = $reader.ReadLine())) {
            $rawLines.Add($entry)
        }
        $writeEncoding = $reader.CurrentEncoding
    } finally {
        $reader.Dispose()
    }

    $beginCount = 0
    $endCount = 0
    $firstBegin = -1
    $firstEnd = -1
    for ($i = 0; $i -lt $rawLines.Count; $i++) {
        if ($rawLines[$i] -eq $beginMarker) {
            $beginCount++
            if ($firstBegin -lt 0) { $firstBegin = $i }
        } elseif ($rawLines[$i] -eq $endMarker) {
            $endCount++
            if ($firstEnd -lt 0) { $firstEnd = $i }
        }
    }
    if (-not (($beginCount -eq 0 -and $endCount -eq 0) -or ($beginCount -eq 1 -and $endCount -eq 1 -and $firstBegin -lt $firstEnd))) {
        throw 'Malformed gantry SSH hardening markers in sshd_config.'
    }

    $filtered = New-Object 'System.Collections.Generic.List[string]'
    $inManaged = $false
    $skipOneBlank = $false
    foreach ($line in $rawLines) {
        if ($line -eq $beginMarker) {
            $inManaged = $true
            continue
        }
        if ($line -eq $endMarker) {
            $inManaged = $false
            $skipOneBlank = $true
            continue
        }
        if ($inManaged) { continue }
        if ($skipOneBlank) {
            $skipOneBlank = $false
            if ($line -eq '') { continue }
        }
        if ($line -match '^\s*(ListenAddress|Port)([\s=]|$)') {
            $filtered.Add("# (disabled by gantry) $line")
        } else {
            $filtered.Add($line)
        }
    }

    $hardeningBlock = @(
        $beginMarker,
        'AddressFamily inet',
        'ListenAddress 127.0.0.1',
        'Port 22',
        'AllowTcpForwarding no',
        'AllowAgentForwarding no',
        'DisableForwarding yes',
        'GatewayPorts no',
        $endMarker
    )
    if ($filtered.Count -gt 0 -and $filtered[0] -ne '') {
        $hardeningBlock += ''
    }
    $updated = New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in $hardeningBlock) { $updated.Add($item) }
    foreach ($item in $filtered) { $updated.Add($item) }

    $sshRoot = Split-Path -Parent $sshdConfig
    $visitedMatch = @{}
    function Test-SshdMatchPolicy {
        param([string] $Path, [bool] $InMatch)
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
        $visitKey = "${InMatch}:$Path"
        if ($visitedMatch.ContainsKey($visitKey)) { return }
        $visitedMatch[$visitKey] = $true
        $localInMatch = $InMatch
        $incReader = [System.IO.StreamReader]::new($Path, [System.Text.UTF8Encoding]::new($false, $true), $true)
        try {
            while ($null -ne ($cfgLine = $incReader.ReadLine())) {
                $trimmed = $cfgLine.TrimStart()
                if ($trimmed -eq '' -or $trimmed.StartsWith('#')) { continue }
                if ($trimmed -match '^([^\s=]+)[\s=]+(.*)$') {
                    $key = $matches[1].ToLowerInvariant()
                    $val = ($matches[2] -replace '\s+#.*$', '').Trim()
                    $lval = $val.ToLowerInvariant()
                    if ($lval.Length -ge 2 -and $lval.StartsWith('"') -and $lval.EndsWith('"')) {
                        $lval = $lval.Substring(1, $lval.Length - 2)
                    }
                } else {
                    $key = $trimmed.ToLowerInvariant()
                    $val = ''
                    $lval = ''
                }
                if ($key -eq 'match') {
                    $localInMatch = $true
                    continue
                }
                if ($key -eq 'include') {
                    foreach ($pat in ($val -split '\s+' | Where-Object { $_ -ne '' })) {
                        $absPat = if ([System.IO.Path]::IsPathRooted($pat)) { $pat } else { Join-Path $sshRoot $pat }
                        Get-Item -Path $absPat -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | ForEach-Object {
                            Test-SshdMatchPolicy -Path $_.FullName -InMatch $localInMatch
                        }
                    }
                    continue
                }
                if ($localInMatch) {
                    if ($key -in @('allowtcpforwarding', 'allowagentforwarding', 'gatewayports') -and $lval -ne 'no') {
                        throw "sshd_config Match block in $Path weakens $key to $val."
                    }
                    if ($key -eq 'disableforwarding' -and $lval -ne 'yes') {
                        throw "sshd_config Match block in $Path weakens $key to $val."
                    }
                }
            }
        } finally {
            $incReader.Dispose()
        }
    }

    try {
        [System.IO.File]::WriteAllLines($sshdConfig, $updated.ToArray(), $writeEncoding)
        Test-SshdMatchPolicy -Path $sshdConfig -InMatch $false

        $sshdCandidates = @(
            (Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe'),
            (Join-Path $env:ProgramFiles 'OpenSSH\sshd.exe')
        )
        $sshdExe = $sshdCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (-not $sshdExe) {
            throw "Cannot locate sshd.exe to validate $sshdConfig."
        }
        $existingHostKeys = Get-ChildItem -Path $sshRoot -Filter 'ssh_host_*_key' -File -ErrorAction SilentlyContinue
        $tmpKeyDir = $null
        $hostKeyArgs = @()
        try {
            if (-not $existingHostKeys) {
                $keygenExe = Join-Path (Split-Path -Parent $sshdExe) 'ssh-keygen.exe'
                if (-not (Test-Path -LiteralPath $keygenExe)) {
                    throw "Cannot locate ssh-keygen.exe next to $sshdExe."
                }
                $tmpKeyDir = Join-Path ([System.IO.Path]::GetTempPath()) ("gantry-sshd-check-" + [guid]::NewGuid().ToString('N'))
                New-Item -ItemType Directory -Path $tmpKeyDir | Out-Null
                $tmpKey = Join-Path $tmpKeyDir 'host_ed25519_key'
                & $keygenExe -q -t ed25519 -N '""' -f $tmpKey
                if ($LASTEXITCODE -ne 0) {
                    throw "Failed to generate temporary SSH host key for validation."
                }
                $hostKeyArgs = @('-o', "HostKey=$tmpKey")
            }
            foreach ($checkUser in @('Administrator', $desktop.Name)) {
                $effective = & $sshdExe -T -f $sshdConfig -C "user=$checkUser,host=localhost,addr=127.0.0.1" @hostKeyArgs
                if ($LASTEXITCODE -ne 0) {
                    throw "Windows OpenSSH configuration validation failed for $checkUser (exit $LASTEXITCODE)."
                }
                $listenLines = @($effective | Where-Object { $_ -like 'listenaddress *' })
                if ($listenLines.Count -eq 0 -or ($listenLines | Where-Object { $_ -ne 'listenaddress 127.0.0.1:22' })) {
                    throw "Windows sshd_config failed loopback-only ListenAddress verification for $checkUser."
                }
                $portLines = @($effective | Where-Object { $_ -like 'port *' })
                if ($portLines.Count -eq 0 -or ($portLines | Where-Object { $_ -ne 'port 22' })) {
                    throw "Windows sshd_config failed Port 22 verification for $checkUser."
                }
                foreach ($requiredLine in @(
                    'addressfamily inet',
                    'allowtcpforwarding no',
                    'allowagentforwarding no',
                    'disableforwarding yes',
                    'gatewayports no'
                )) {
                    if ($effective -notcontains $requiredLine) {
                        throw "Windows sshd_config missing required directive for ${checkUser}: $requiredLine"
                    }
                }
            }
        } finally {
            if ($tmpKeyDir -and (Test-Path -LiteralPath $tmpKeyDir)) {
                Remove-Item -LiteralPath $tmpKeyDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {
        [System.IO.File]::WriteAllBytes($sshdConfig, $originalBytes)
        throw
    }
}

Write-Host 'Restart the guest to start the Gantry service and desktop helper.'
