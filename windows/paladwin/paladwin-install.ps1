#Requires -Version 5.1
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Bootstrap PowerShell 7.6+, PSTui, Paladwin modules, and fallback shed-scripts.
.DESCRIPTION
Runs elevated in Windows PowerShell 5.1 (or PowerShell 7+).
Prepares ACL-protected C:\paladwin directories, ensures PowerShell 7.6+ is
available (x64 MSI primary, portable x64 .zip fallback), downloads Paladwin,
its modules, and the standalone fallback shed-scripts directly from GitHub,
saves pinned PSTui 1.0.0 locally for offline use, and writes C:\paladwin\paladwin.cmd.

NOTE
  shed-recovery.ps1 is intentionally excluded.
.PARAMETER Branch
Download Paladwin and shed-scripts from shed-branch instead of master.
.EXAMPLE
.\paladwin-install.ps1
.EXAMPLE
.\paladwin-install.ps1 -Branch
#>
[CmdletBinding()]
param(
    [switch]$Branch
)

$InstallDir = 'C:\paladwin'

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (Test-Path variable:global:PSNativeCommandUseErrorActionPreference) {
    $global:PSNativeCommandUseErrorActionPreference = $false
}
$PSNativeCommandUseErrorActionPreference = $false
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$script:PwshVersion = '7.6.11'
$script:PwshMsiUrl = "https://github.com/PowerShell/PowerShell/releases/download/v$($script:PwshVersion)/PowerShell-$($script:PwshVersion)-win-x64.msi"
$script:PwshMsiSha256 = '630C66F5D33CC658B30A3D1DF597DA9A02324A8704F4A912D20A99A09AB9DB87'
$script:PwshZipUrl = "https://github.com/PowerShell/PowerShell/releases/download/v$($script:PwshVersion)/PowerShell-$($script:PwshVersion)-win-x64.zip"
$script:PwshZipSha256 = '6BE9B24D7675E053209E4C7A388F01524D95C8EB083523B45EE40523D91A463A'
$script:PstuiVersion = '1.0.0'

$script:PaladwinFiles = @(
    'paladwin.ps1',
    'modules/Shed.Core.psm1',
    'modules/Shed.Monitor.psm1',
    'modules/Shed.Hardening.psm1',
    'modules/Shed.Dns.psm1',
    'modules/Shed.Scraper.psm1',
    'modules/Shed.Installs.psm1',
    'shed-scripts/shed-dns.ps1',
    'shed-scripts/shed-hardening.ps1',
    'shed-scripts/shed-installs.ps1',
    'shed-scripts/shed-scraper.ps1'
)

function Write-RunHeading {
    param([string]$Title)
    Write-Host
    Write-Host "== $Title ==" -ForegroundColor Cyan -BackgroundColor Black
}

function Write-Log {
    param([string]$Message, [ValidateSet('INFO', 'WARN', 'ERROR', 'SUCCESS')][string]$Level = 'INFO')
    $colors = @{ INFO = 'White'; WARN = 'Yellow'; ERROR = 'Red'; SUCCESS = 'Green' }
    $line = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Level] $Message"
    Write-Host $line -ForegroundColor $colors[$Level] -BackgroundColor Black
}

function Set-InstallConsoleColors {
    try {
        [Console]::BackgroundColor = [ConsoleColor]::Black
        [Console]::ForegroundColor = [ConsoleColor]::White
    } catch {}
    try {
        $Host.UI.RawUI.BackgroundColor = 'Black'
        $Host.UI.RawUI.ForegroundColor = 'White'
    } catch {}
}

function Get-TrustedOwnerSids {
    @('S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
        [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
}

function Test-TrustedPath {
    param([string]$Path, [switch]$Recurse)
    try {
        $trusted = @(Get-TrustedOwnerSids)
        $writeRights = [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        $pending = [Collections.Generic.Stack[object]]::new()
        $pending.Push($item)
        if ($Recurse -and $item.PSIsContainer) {
            $directories = [Collections.Generic.Stack[object]]::new()
            $directories.Push($item)
            while ($directories.Count) {
                foreach ($child in @(Get-ChildItem -LiteralPath $directories.Pop().FullName -Force -ErrorAction Stop)) {
                    if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
                    $pending.Push($child)
                    if ($child.PSIsContainer) { $directories.Push($child) }
                }
            }
        }
        $parent = if ($item.PSIsContainer) { $item.Parent } else { $item.Directory }
        while ($parent -and $parent.Parent) { $pending.Push($parent); $parent = $parent.Parent }
        while ($pending.Count) {
            $current = $pending.Pop()
            if ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
            $acl = Get-Acl -LiteralPath $current.FullName -ErrorAction Stop
            if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) { return $false }
            foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -eq 'Allow' -and
                    ($rule.FileSystemRights -band $writeRights) -and $rule.IdentityReference.Value -notin $trusted) { return $false }
            }
        }
        return $true
    } catch { return $false }
}

function Initialize-Directory {
    param([string]$Path, [switch]$Private)
    $fullPath = [IO.Path]::GetFullPath($Path)
    $parent = [IO.DirectoryInfo]::new($fullPath)
    $trustedOwners = @(Get-TrustedOwnerSids)
    while ($parent -and $parent.Parent) {
        if (Test-Path -LiteralPath $parent.FullName) {
            $existing = Get-Item -LiteralPath $parent.FullName -Force -ErrorAction Stop
            if (-not $existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Refusing linked/non-directory workspace: $($parent.FullName)"
            }
            $owner = (Get-Acl -LiteralPath $parent.FullName -ErrorAction Stop).GetOwner([Security.Principal.SecurityIdentifier]).Value
            if ($owner -notin $trustedOwners) { throw "Untrusted workspace owner at $($parent.FullName). Use a clean Administrator-owned directory." }
        }
        $parent = $parent.Parent
    }
    $null = New-Item -ItemType Directory -Path $fullPath -Force -ErrorAction Stop
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true, $false)
    $security.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
    foreach ($sid in @('S-1-5-32-544', 'S-1-5-18')) {
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new($sid), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    if (-not $Private) {
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            [Security.Principal.SecurityIdentifier]::new('S-1-5-32-545'), 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $fullPath -AclObject $security -ErrorAction Stop
    if (-not (Test-TrustedPath $fullPath)) { throw "Workspace permission verification failed: $fullPath" }
    $verified = Get-Acl -LiteralPath $fullPath -ErrorAction Stop
    if (-not $verified.AreAccessRulesProtected) { throw "Workspace still inherits permissions: $fullPath" }
    if ($Private) {
        foreach ($rule in $verified.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544')) {
                throw "Private workspace has unexpected access: $fullPath"
            }
        }
    }
}

function Test-MicrosoftSignedBinary {
    param([string]$Path)
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        return ($signature.Status -eq 'Valid' -and $signature.SignerCertificate -and
            $signature.SignerCertificate.Subject -match '(?:^|,\s*)O=Microsoft Corporation(?:,|$)')
    } catch { return $false }
}

function Invoke-BitsDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [string]$Description = (Split-Path -Leaf $OutFile)
    )
    $jobName = "paladwin-install-$([guid]::NewGuid())"
    $partialPath = $null
    try {
        Import-Module BitsTransfer -ErrorAction Stop
        $bits = Get-Service -Name BITS -ErrorAction Stop
        if ($bits.StartType -eq 'Disabled') {
            Write-Log 'BITS was disabled; enabling Manual startup for downloads.' 'INFO'
            Set-Service -Name BITS -StartupType Manual -ErrorAction Stop
        }
        if ($bits.Status -ne 'Running') { Start-Service -Name BITS -ErrorAction Stop }

        $destination = [IO.Path]::GetFullPath($OutFile)
        $parent = [IO.Path]::GetDirectoryName($destination)
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $parent -Force -ErrorAction Stop
        }
        $partialPath = Join-Path $parent (".$([IO.Path]::GetFileName($destination)).$([guid]::NewGuid()).partial")
        Write-Log "Downloading $Description via BITS..."
        Start-BitsTransfer -Source $Url -Destination $partialPath -TransferType Download `
            -Priority Foreground -DisplayName $jobName -Description $Description `
            -RetryInterval 60 -RetryTimeout 180 -ErrorAction Stop | Out-Null
        if (-not (Test-Path -LiteralPath $partialPath -PathType Leaf) -or
            (Get-Item -LiteralPath $partialPath -Force -ErrorAction Stop).Length -le 0) {
            throw 'BITS did not produce a nonempty download.'
        }
        Move-Item -LiteralPath $partialPath -Destination $destination -Force -ErrorAction Stop
        Write-Log "Downloaded $Description via BITS." 'SUCCESS'
        return $true
    } catch {
        Write-Log "BITS download failed for ${Description}: $($_.Exception.Message)" 'WARN'
        try {
            Get-BitsTransfer -ErrorAction Stop | Where-Object DisplayName -EQ $jobName |
                Remove-BitsTransfer -ErrorAction Stop | Out-Null
        } catch {}
        return $false
    } finally {
        if ($partialPath -and (Test-Path -LiteralPath $partialPath)) {
            try { Remove-Item -LiteralPath $partialPath -Force -ErrorAction Stop } catch {}
        }
    }
}

function Invoke-WebDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [string]$Description = (Split-Path -Leaf $OutFile)
    )
    $partialPath = $null
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $destination = [IO.Path]::GetFullPath($OutFile)
        $parent = [IO.Path]::GetDirectoryName($destination)
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            $null = New-Item -ItemType Directory -Path $parent -Force -ErrorAction Stop
        }
        $partialPath = Join-Path $parent (".$([IO.Path]::GetFileName($destination)).$([guid]::NewGuid()).partial")
        Write-Log "Downloading $Description via HTTPS fallback..."
        $params = @{
            Uri         = $Url
            OutFile     = $partialPath
            ErrorAction = 'Stop'
        }
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            $params['UseBasicParsing'] = $true
        }
        Invoke-WebRequest @params
        if (-not (Test-Path -LiteralPath $partialPath -PathType Leaf) -or
            (Get-Item -LiteralPath $partialPath -Force -ErrorAction Stop).Length -le 0) {
            throw 'HTTPS download produced an empty file.'
        }
        Move-Item -LiteralPath $partialPath -Destination $destination -Force -ErrorAction Stop
        Write-Log "Downloaded $Description via HTTPS fallback." 'SUCCESS'
        return $true
    } catch {
        Write-Log "HTTPS download failed for ${Description}: $($_.Exception.Message)" 'ERROR'
        return $false
    } finally {
        if ($partialPath -and (Test-Path -LiteralPath $partialPath)) {
            try { Remove-Item -LiteralPath $partialPath -Force -ErrorAction Stop } catch {}
        }
    }
}

function Invoke-FileDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$OutFile,
        [string]$ExpectedSha256,
        [string]$Description = (Split-Path -Leaf $OutFile)
    )
    $ok = Invoke-BitsDownload -Url $Url -OutFile $OutFile -Description $Description
    if (-not $ok) {
        $ok = Invoke-WebDownload -Url $Url -OutFile $OutFile -Description $Description
    }
    if (-not $ok) { return $false }
    if ($ExpectedSha256) {
        $actual = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256 -ErrorAction Stop).Hash
        if ($actual -ine $ExpectedSha256) {
            Write-Log "SHA-256 mismatch for ${Description}: expected $ExpectedSha256, got $actual." 'ERROR'
            return $false
        }
        Write-Log "Verified SHA-256 for $Description." 'SUCCESS'
    }
    return $true
}

function Test-PowerShell7Executable {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $false }
    foreach ($rejected in $script:RejectedPwshDirectories) {
        if ([IO.Path]::GetFullPath($Path).StartsWith($rejected.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    $parent = Split-Path -Path $Path -Parent
    if (-not (Test-TrustedPath $parent -Recurse)) {
        Write-Log "Skipping untrusted pwsh directory: $parent" 'WARN'
        return $false
    }
    if (-not (Test-MicrosoftSignedBinary $Path)) {
        $sigStatus = try { (Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop).Status } catch { $_.Exception.Message }
        Write-Log "Skipping non-Microsoft or invalid-signature pwsh candidate: $Path (signature: $sigStatus)" 'WARN'
        return $false
    }
    $prevUpdateCheck = $env:POWERSHELL_UPDATECHECK
    $prevEap = $ErrorActionPreference
    try {
        $env:POWERSHELL_UPDATECHECK = 'Off'
        # Prevent Windows PowerShell 5.1 from turning the first stderr line into a terminating error.
        $ErrorActionPreference = 'Continue'
        $rawOut = @(& $Path -NoLogo -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()' 2>&1)
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        $outText = (@($rawOut | ForEach-Object { [string]$_ }) -join ' | ').Trim()
        if ($code -ne 0) {
            Write-Log "pwsh version check failed for $Path (exit code $code): $outText" 'WARN'
            return $false
        }
        $verLine = @($rawOut | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ -match '^\d+\.\d+\.\d+' }) | Select-Object -First 1
        if (-not $verLine) {
            Write-Log "pwsh version check returned no version string for ${Path}: $outText" 'WARN'
            return $false
        }
        $clean = ($verLine -split '-')[0]
        $parsed = [version]$clean
        if ($parsed -lt [version]'7.6.0') {
            Write-Log "Skipping older pwsh version $parsed at $Path (need >= 7.6.0)." 'WARN'
            return $false
        }
        return $true
    } catch {
        Write-Log "pwsh version check threw for ${Path}: $($_.Exception.Message)" 'WARN'
        return $false
    } finally {
        $ErrorActionPreference = $prevEap
        if ($null -eq $prevUpdateCheck) { Remove-Item Env:POWERSHELL_UPDATECHECK -ErrorAction SilentlyContinue }
        else { $env:POWERSHELL_UPDATECHECK = $prevUpdateCheck }
    }
}

function Get-PowerShell7Path {
    foreach ($cmd in @(Get-Command pwsh.exe -CommandType Application -All -ErrorAction SilentlyContinue)) {
        if (Test-PowerShell7Executable $cmd.Source) { return $cmd.Source }
    }
    foreach ($candidate in @(
        "$env:ProgramFiles\PowerShell\7\pwsh.exe",
        (Join-Path $script:PortablePwshDirectory 'pwsh.exe')
    )) {
        if (Test-PowerShell7Executable $candidate) { return $candidate }
    }
    return $null
}

function Install-PortablePowerShell7 {
    param([string]$DownloadsDir, [string]$InstallDir)
    $zipPath = Join-Path $DownloadsDir "PowerShell-$($script:PwshVersion)-win-x64.zip"
    if (-not (Invoke-FileDownload -Url $script:PwshZipUrl -OutFile $zipPath -ExpectedSha256 $script:PwshZipSha256 -Description "PowerShell $($script:PwshVersion) portable ZIP")) {
        throw 'Could not download PowerShell 7 portable ZIP fallback.'
    }
    try { Unblock-File -LiteralPath $zipPath -ErrorAction SilentlyContinue } catch {}
    $staging = Join-Path $InstallDir ("pwsh-stage-" + [guid]::NewGuid().ToString('N'))
    try {
        Initialize-Directory $staging
        Expand-Archive -LiteralPath $zipPath -DestinationPath $staging -Force
        try { Get-ChildItem -LiteralPath $staging -Recurse -File -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue } catch {}
        $stagedExe = Join-Path $staging 'pwsh.exe'
        if (-not (Test-TrustedPath $staging -Recurse) -or -not (Test-MicrosoftSignedBinary $stagedExe)) {
            throw 'Portable PowerShell archive failed signature or trust verification.'
        }
        $dest = $script:PortablePwshDirectory
        if (Test-Path -LiteralPath $dest) {
            if (-not (Test-TrustedPath $dest -Recurse)) {
                $dest = Join-Path $InstallDir ("pwsh-clean-" + [guid]::NewGuid().ToString('N'))
            } else {
                Remove-Item -LiteralPath $dest -Recurse -Force -ErrorAction Stop
            }
        }
        [IO.Directory]::Move($staging, $dest)
        Initialize-Directory $dest
        $exe = Join-Path $dest 'pwsh.exe'
        if (-not (Test-PowerShell7Executable $exe)) {
            throw 'Portable PowerShell verification failed after extraction. Check the warning above and the transcript log.'
        }
        $script:PortablePwshDirectory = $dest
        return $exe
    } finally {
        if (Test-Path -LiteralPath $staging) {
            try { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction Stop } catch {}
        }
    }
}

function Initialize-PowerShell7 {
    param([string]$DownloadsDir, [string]$InstallDir, [switch]$SkipInstall)
    $existing = Get-PowerShell7Path
    if ($existing) {
        Write-Log "PowerShell 7.6+ already available: $existing" 'SUCCESS'
        return $existing
    }
    if ($SkipInstall) {
        throw 'PowerShell 7.6+ was not found and -SkipPwsh was specified.'
    }

    # Primary: x64 MSI installer
    $msiPath = Join-Path $DownloadsDir "PowerShell-$($script:PwshVersion)-win-x64.msi"
    if (Invoke-FileDownload -Url $script:PwshMsiUrl -OutFile $msiPath -ExpectedSha256 $script:PwshMsiSha256 -Description "PowerShell $($script:PwshVersion) MSI") {
        try { Unblock-File -LiteralPath $msiPath -ErrorAction SilentlyContinue } catch {}
        if (Test-TrustedPath $msiPath) {
            try {
                Write-Log "Installing PowerShell $($script:PwshVersion) via MSI..."
                $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @(
                    '/i', "`"$msiPath`"", '/qn', '/norestart',
                    'ADD_EXPLORER_CONTEXT_MENU_OPENPOWERSHELL=1',
                    'ENABLE_PSREMOTING=0',
                    'REGISTER_MANIFEST=1'
                ) -Wait -PassThru -ErrorAction Stop
                if ($proc.ExitCode -in 0, 3010) {
                    $installed = Get-PowerShell7Path
                    if ($installed) {
                        if ($proc.ExitCode -eq 3010) {
                            Write-Log 'PowerShell 7 MSI succeeded (Windows requested a reboot later).' 'WARN'
                        } else {
                            Write-Log "PowerShell 7 installed via MSI: $installed" 'SUCCESS'
                        }
                        return $installed
                    }
                }
                Write-Log "PowerShell 7 MSI exited with code $($proc.ExitCode); trying portable ZIP fallback." 'WARN'
            } catch {
                Write-Log "PowerShell 7 MSI install failed ($($_.Exception.Message)); trying portable ZIP fallback." 'WARN'
            }
        } else {
            Write-Log 'Downloaded PowerShell 7 MSI failed path trust check; trying portable ZIP fallback.' 'WARN'
        }
    } else {
        Write-Log 'PowerShell 7 MSI download failed; trying portable ZIP fallback.' 'WARN'
    }

    # Backup / Fallback: official portable x64 ZIP extracted to C:\paladwin\pwsh
    $portable = Install-PortablePowerShell7 -DownloadsDir $DownloadsDir -InstallDir $InstallDir
    Write-Log "PowerShell 7 installed via portable ZIP fallback: $portable" 'SUCCESS'
    return $portable
}

function Install-PaladwinPayload {
    param(
        [string]$PaladwinDir,
        [string]$BranchName,
        [string]$SourceOverride,
        [switch]$KeepExisting
    )
    $repoBase = "https://raw.githubusercontent.com/UWStout-CCDC/CCDC-scripts/$BranchName/windows/paladwin"
    $results = [Collections.Generic.List[object]]::new()

    if ($SourceOverride) {
        $SourceOverride = [IO.Path]::GetFullPath($SourceOverride)
        if (-not (Test-Path -LiteralPath $SourceOverride -PathType Container)) {
            throw "LocalSource directory not found: $SourceOverride"
        }
        Write-Log "Installing Paladwin files from local directory: $SourceOverride"
    } else {
        Write-Log "Fetching Paladwin files from $repoBase"
    }

    foreach ($relPath in $script:PaladwinFiles) {
        $dest = Join-Path $PaladwinDir ($relPath.Replace('/', '\'))
        $parent = Split-Path -Path $dest -Parent
        if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
            Initialize-Directory $parent
        }
        if ($KeepExisting -and (Test-Path -LiteralPath $dest -PathType Leaf)) {
            $results.Add([PSCustomObject]@{ File = $relPath; Status = 'Skipped'; Details = 'Kept existing file' })
            continue
        }

        if ($SourceOverride) {
            $src = Join-Path $SourceOverride ($relPath.Replace('/', '\'))
            if (-not (Test-Path -LiteralPath $src -PathType Leaf)) {
                Write-Log "Missing local source file: $src" 'ERROR'
                $results.Add([PSCustomObject]@{ File = $relPath; Status = 'Failed'; Details = "Missing $src" })
                continue
            }
            $tmp = Join-Path $parent (".$([IO.Path]::GetFileName($dest)).$([guid]::NewGuid()).partial")
            try {
                Copy-Item -LiteralPath $src -Destination $tmp -Force -ErrorAction Stop
                Move-Item -LiteralPath $tmp -Destination $dest -Force -ErrorAction Stop
                $results.Add([PSCustomObject]@{ File = $relPath; Status = 'Success'; Details = 'Copied from LocalSource' })
            } catch {
                if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
                $results.Add([PSCustomObject]@{ File = $relPath; Status = 'Failed'; Details = $_.Exception.Message })
            }
        } else {
            $url = "$repoBase/$relPath"
            if (Invoke-FileDownload -Url $url -OutFile $dest -Description $relPath) {
                $results.Add([PSCustomObject]@{ File = $relPath; Status = 'Success'; Details = "Downloaded ($BranchName)" })
            } else {
                $results.Add([PSCustomObject]@{ File = $relPath; Status = 'Failed'; Details = "Download failed: $url" })
            }
        }
    }
    return $results
}

function Install-PaladwinDependencies {
    param([string]$PwshPath, [string]$DepsDir)
    Initialize-Directory $DepsDir
    $expectedManifest = Join-Path $DepsDir "PSTui\$($script:PstuiVersion)\PSTui.psd1"
    if ((Test-Path -LiteralPath $expectedManifest -PathType Leaf) -and (Test-TrustedPath $DepsDir -Recurse)) {
        Write-Log "PSTui $($script:PstuiVersion) already staged at $DepsDir" 'SUCCESS'
        return $true
    }
    Write-Log "Saving PSTui $($script:PstuiVersion) to $DepsDir using pwsh..."
    $escapedDeps = $DepsDir.Replace("'", "''")
    $cmd = @"
`$ErrorActionPreference = 'Stop'
`$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
`$saved = `$false
if (Get-Command Save-PSResource -ErrorAction SilentlyContinue) {
    try {
        Save-PSResource -Name 'PSTui' -Version '$($script:PstuiVersion)' -Repository 'PSGallery' -Path '$escapedDeps' -TrustRepository -ErrorAction Stop
        `$saved = Test-Path -LiteralPath (Join-Path '$escapedDeps' 'PSTui\$($script:PstuiVersion)\PSTui.psd1') -PathType Leaf
    } catch {
        Write-Output "Save-PSResource failed: `$(`$_.Exception.Message)"
    }
}
if (-not `$saved) {
    Save-Module -Name 'PSTui' -RequiredVersion '$($script:PstuiVersion)' -Repository 'PSGallery' -Path '$escapedDeps' -Force -ErrorAction Stop
}
"@
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    # Prevent Windows PowerShell 5.1 from turning the first stderr line ("Save-PSResource:") into a terminating error.
    $prevEap = $ErrorActionPreference
    $exitCode = 1
    $output = @()
    try {
        $ErrorActionPreference = 'Continue'
        $rawOut = & $PwshPath -NoLogo -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
        $exitCode = $LASTEXITCODE
        $output = @($rawOut | ForEach-Object { [string]$_ })
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($exitCode -ne 0 -or -not (Test-Path -LiteralPath $expectedManifest -PathType Leaf)) {
        Write-Log "Failed to stage PSTui $($script:PstuiVersion) (exit $exitCode): $($output -join ' | ')" 'WARN'
        return $false
    }
    if (-not (Test-TrustedPath $DepsDir -Recurse)) {
        throw "PSTui dependency directory failed trust verification: $DepsDir"
    }
    Write-Log "PSTui $($script:PstuiVersion) saved and verified." 'SUCCESS'
    return $true
}

function Update-MachinePath {
    param([string[]]$CandidateDirectories)
    try {
        $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
        $entries = @($machinePath -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -notin $script:RejectedPwshDirectories })
        $toAdd = @($CandidateDirectories | Where-Object { $_ -and (Test-TrustedPath $_) -and $_ -notin $entries })
        $updated = (@($entries) + @($toAdd) | Select-Object -Unique) -join ';'
        if ($updated -ne $machinePath) {
            [Environment]::SetEnvironmentVariable('Path', $updated, 'Machine')
            $procEntries = @($env:Path -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -notin $script:RejectedPwshDirectories })
            $env:Path = (@($updated -split ';') + $procEntries | Select-Object -Unique) -join ';'
            Write-Log "Updated Machine PATH with: $($toAdd -join ', ')" 'SUCCESS'
        }
    } catch {
        Write-Log "Could not update Machine PATH: $($_.Exception.Message)" 'WARN'
    }
}

function New-PaladwinLauncher {
    param([string]$InstallDir, [string]$PwshPath, [string]$PaladwinEntry)
    $launcherPath = Join-Path $InstallDir 'paladwin.cmd'
    $content = "@echo off`r`n`"$PwshPath`" -NoProfile -ExecutionPolicy Bypass -File `"$PaladwinEntry`" %*`r`n"
    [IO.File]::WriteAllText($launcherPath, $content, [Text.Encoding]::ASCII)
    Write-Log "Launcher created: $launcherPath" 'SUCCESS'
    return $launcherPath
}

# -----------------------------------------------------------------------------
# MAIN EXECUTION
# -----------------------------------------------------------------------------
Set-InstallConsoleColors
if ($Host.PrivateData) {
    $Host.PrivateData.WarningBackgroundColor = 'Black'
    $Host.PrivateData.WarningForegroundColor = 'Yellow'
    $Host.PrivateData.ErrorBackgroundColor = 'Black'
    $Host.PrivateData.ErrorForegroundColor = 'Red'
}
$PSDefaultParameterValues['Write-Host:BackgroundColor'] = 'Black'
Clear-Host

$splash = @'
                             ,--,                                                                     
,-.----.                  ,---.'|                                                                ,--. 
\    /  \     ,---,       |   | :      ,---,           ,---,               .---.   ,---,       ,--.'| 
|   :    \   '  .' \      :   : |     '  .' \        .'  .' `\            /. ./|,`--.' |   ,--,:  : | 
|   |  .\ : /  ;    '.    |   ' :    /  ;    '.    ,---.'     \       .--'.  ' ;|   :  :,`--.'`|  ' : 
.   :  |: |:  :       \   ;   ; '   :  :       \   |   |  .`\  |     /__./ \ : |:   |  '|   :  :  | | 
|   |   \ ::  |   /\   \  '   | |__ :  |   /\   \  :   : |  '  | .--'.  '   \' .|   :  |:   |   \ | : 
|   : .   /|  :  ' ;.   : |   | :.'||  :  ' ;.   : |   ' '  ;  :/___/ \ |    ' ''   '  ;|   : '  '; | 
;   | |`-' |  |  ;/  \   \'   :    ;|  |  ;/  \   \'   | ;  .  |;   \  \;      :|   |  |'   ' ;.    ; 
|   | ;    '  :  | \  \ ,'|   |  ./ '  :  | \  \ ,'|   | :  |  ' \   ;  `      |'   :  ;|   | | \   | 
:   ' |    |  |  '  '--'  ;   : ;   |  |  '  '--'  '   : | /  ;   .   \    .\  ;|   |  ''   : |  ; .' 
:   : :    |  :  :        |   ,/    |  :  :        |   | '` ,/     \   \   ' \ |'   :  ||   | '`--'   
|   | :    |  | ,'        '---'     |  | ,'        ;   :  .'        :   '  |--" ;   |.' '   : |       
`---'.|    `--''                    `--''          |   ,.'           \   \ ;    '---'   ;   |.'       
  `---`                                            '---'              '---"             '---'         

            ___                    +--------------------------------------------+
    `=/~~~~~   ~\                  |            paladwin-install.ps1            |
     | ,      ,_ `\_/~\-           |    made for MWCCDC 2026-27' qualifiers     |
     >/'>/ ~|||`\( ,~\-            |     pwsh 7.6 + Paladwin + shed-scripts     |
     |  |   `||   \;               |                                            |
\\\\//\\\/TX\\//\\\\|//            |  <------------ that's kayne                |
                                   +--------------------------------------------+
'@
Write-Host $splash -ForegroundColor Red -BackgroundColor Black

$LogsDir = Join-Path $InstallDir 'logs'
$DownloadsDir = Join-Path $InstallDir 'downloads'
$PaladwinDir = $InstallDir
$DepsDir = Join-Path $PaladwinDir 'deps'
$script:PortablePwshDirectory = Join-Path $InstallDir 'pwsh'
$script:RejectedPwshDirectories = @()

if ((Test-Path -LiteralPath $script:PortablePwshDirectory) -and
    -not (Test-TrustedPath $script:PortablePwshDirectory -Recurse)) {
    $script:RejectedPwshDirectories += $script:PortablePwshDirectory
    Write-Log "Existing portable pwsh directory is untrusted; leaving it unused: $script:PortablePwshDirectory" 'WARN'
    $script:PortablePwshDirectory = Join-Path $InstallDir ("pwsh-clean-" + [guid]::NewGuid().ToString('N'))
}

Initialize-Directory $InstallDir
Initialize-Directory $LogsDir -Private
Initialize-Directory $DownloadsDir -Private
Initialize-Directory (Join-Path $PaladwinDir 'modules')
Initialize-Directory $DepsDir
Initialize-Directory (Join-Path $PaladwinDir 'shed-scripts')

$transcriptPath = Join-Path $LogsDir ("paladwin-install-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N') + '.log')
try { Start-Transcript -LiteralPath $transcriptPath -ErrorAction Stop | Out-Null } catch {}

$exitCode = 0
try {
    Write-RunHeading 'PowerShell 7.6 setup'
    $pwshPath = Initialize-PowerShell7 -DownloadsDir $DownloadsDir -InstallDir $InstallDir

    Write-RunHeading 'Paladwin and fallback scripts'
    $branchName = if ($Branch) { 'shed-branch' } else { 'master' }
    $fileResults = @(Install-PaladwinPayload -PaladwinDir $PaladwinDir -BranchName $branchName)
    $fileResults | Format-Table File, Status, Details -AutoSize -Wrap | Out-String | Write-Host

    $failedFiles = @($fileResults | Where-Object Status -EQ 'Failed')
    if ($failedFiles.Count) {
        throw "Failed to install $($failedFiles.Count) required Paladwin file(s)."
    }

    Write-RunHeading 'TUI dependencies (PSTui)'
    $depsReady = Install-PaladwinDependencies -PwshPath $pwshPath -DepsDir $DepsDir
    if (-not $depsReady) {
        Write-Log 'PSTui was not staged; paladwin.ps1 will start in console fallback mode until PSTui is installed.' 'WARN'
    }

    Write-RunHeading 'Launcher and PATH'
    $paladwinEntry = Join-Path $PaladwinDir 'paladwin.ps1'
    $launcher = New-PaladwinLauncher -InstallDir $InstallDir -PwshPath $pwshPath -PaladwinEntry $paladwinEntry
    $pathAdditions = @($InstallDir)
    if ($pwshPath.StartsWith($InstallDir, [StringComparison]::OrdinalIgnoreCase)) {
        $pathAdditions += (Split-Path -Path $pwshPath -Parent)
    }
    Update-MachinePath -CandidateDirectories $pathAdditions

    Write-RunHeading 'Install complete'
    Write-Log "PowerShell 7 : $pwshPath" 'SUCCESS'
    Write-Log "Paladwin     : $paladwinEntry" 'SUCCESS'
    Write-Log "Launcher     : $launcher" 'SUCCESS'
    Write-Log "Fallback CLI : $(Join-Path $PaladwinDir 'shed-scripts')" 'INFO'
    Write-Log "Run 'paladwin' (or `"$pwshPath`" -NoProfile -File `"$paladwinEntry`") to launch." 'INFO'
} catch {
    $exitCode = 1
    Write-Log "Paladwin install failed: $($_.Exception.Message)" 'ERROR'
} finally {
    try { Stop-Transcript -ErrorAction SilentlyContinue | Out-Null } catch {}
}

exit $exitCode
