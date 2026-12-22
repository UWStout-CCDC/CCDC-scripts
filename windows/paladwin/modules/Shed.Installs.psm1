#Requires -Version 5.1

Set-StrictMode -Version Latest

function Get-ToolInstallStatus {
    param([string]$InstallDir = 'C:\paladwin')

    $sysDir = Join-Path $InstallDir 'Sysinternals'
    $sysReady = (Test-Path -LiteralPath (Join-Path $sysDir 'procexp64.exe')) -or (Test-Path -LiteralPath (Join-Path $sysDir 'Autoruns.exe'))
    $npcapReady = Test-Path -LiteralPath "$env:SystemRoot\System32\Npcap\wpcap.dll"
    $wingetCmd = Get-Command winget.exe -ErrorAction SilentlyContinue
    $portableWg = Join-Path $InstallDir 'winget\winget.exe'
    $wingetPath = if ($wingetCmd) { $wingetCmd.Source } elseif (Test-Path -LiteralPath $portableWg) { $portableWg } else { $null }
    $ffReady = (Test-Path "$env:ProgramFiles\Mozilla Firefox\firefox.exe") -or (Test-Path "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe")
    $7zReady = (Test-Path "$env:ProgramFiles\7-Zip\7z.exe") -or (Test-Path "${env:ProgramFiles(x86)}\7-Zip\7z.exe")
    $wfcReady = [bool](Get-Service -Name wfcs -ErrorAction SilentlyContinue)
    $mbamReady = Test-Path "$env:ProgramFiles\Malwarebytes\Anti-Malware\mbam.exe"

    @(
        [PSCustomObject]@{ Tool = 'Sysinternals'; Method = 'BITS ZIP'; Installed = $sysReady; Details = $sysDir },
        [PSCustomObject]@{ Tool = 'Npcap'; Method = 'BITS EXE'; Installed = $npcapReady; Details = 'WinPcap compat mode' },
        [PSCustomObject]@{ Tool = 'WinGet'; Method = 'Portable/Client'; Installed = [bool]$wingetPath; Details = $(if ($wingetPath) { $wingetPath } else { 'Unavailable' }) },
        [PSCustomObject]@{ Tool = 'Mozilla.Firefox'; Method = 'WinGet/BITS'; Installed = $ffReady; Details = 'Browser' },
        [PSCustomObject]@{ Tool = '7zip.7zip'; Method = 'WinGet/MSI'; Installed = $7zReady; Details = 'Archiver' },
        [PSCustomObject]@{ Tool = 'BiniSoft.WindowsFirewallControl'; Method = 'WinGet/EXE'; Installed = $wfcReady; Details = 'wfcs service' },
        [PSCustomObject]@{ Tool = 'Malwarebytes.Malwarebytes'; Method = 'WinGet'; Installed = $mbamReady; Details = 'Interactive scanner' }
    )
}

function Expand-PaladwinArchive {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$DestinationPath
    )
    if (-not (Test-Path -LiteralPath $DestinationPath)) {
        $null = New-Item -ItemType Directory -Path $DestinationPath -Force -ErrorAction Stop
    }
    $7z = @("$env:ProgramFiles\7-Zip\7z.exe", "${env:ProgramFiles(x86)}\7-Zip\7z.exe") |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($7z) {
        $p = Start-Process -FilePath $7z -ArgumentList 'x', '-y', "`"-o$DestinationPath`"", "`"$Path`"" -NoNewWindow -Wait -PassThru
        if ($p.ExitCode -eq 0) { return }
    }
    Expand-Archive -LiteralPath $Path -DestinationPath $DestinationPath -Force -ErrorAction Stop
}

function Invoke-ToolTransfer {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$Destination
    )
    $parent = Split-Path -Path $Destination -Parent
    $null = Initialize-PaladwinDirectory $parent -Private
    $partial = Join-Path $parent (".$([IO.Path]::GetFileName($Destination)).$([guid]::NewGuid()).partial")
    try {
        try {
            Import-Module BitsTransfer -ErrorAction Stop
            $bits = Get-Service -Name BITS -ErrorAction Stop
            if ($bits.StartType -eq 'Disabled') { Set-Service -Name BITS -StartupType Manual -ErrorAction Stop }
            if ($bits.Status -ne 'Running') { Start-Service -Name BITS -ErrorAction Stop }
            $jobName = "paladwin-tool-$([guid]::NewGuid())"
            try {
                Start-BitsTransfer -Source $Url -Destination $partial -TransferType Download -Priority Foreground -DisplayName $jobName -RetryInterval 60 -RetryTimeout 180 -ErrorAction Stop | Out-Null
            } catch {
                try { Get-BitsTransfer | Where-Object DisplayName -EQ $jobName | Remove-BitsTransfer -ErrorAction SilentlyContinue } catch {}
                throw
            }
        } catch {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $Url -OutFile $partial -ErrorAction Stop
        }
        if (-not (Test-Path -LiteralPath $partial -PathType Leaf) -or (Get-Item -LiteralPath $partial).Length -le 0) {
            throw "Empty download from $Url"
        }
        Move-Item -LiteralPath $partial -Destination $Destination -Force -ErrorAction Stop
    } finally {
        if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue }
    }
}

function Install-SysinternalsSuite {
    param(
        [string]$InstallDir = 'C:\paladwin',
        [string]$DownloadsDir = 'C:\paladwin\downloads',
        [string]$ActionsFile
    )
    if (-not (Test-PaladwinElevated)) { throw 'Installing Sysinternals requires Administrator.' }
    $zip = Join-Path $DownloadsDir 'SysinternalsSuite.zip'
    $dest = Initialize-PaladwinDirectory (Join-Path $InstallDir 'Sysinternals')
    Invoke-ToolTransfer -Url 'https://download.sysinternals.com/files/SysinternalsSuite.zip' -Destination $zip
    Expand-PaladwinArchive -Path $zip -DestinationPath $dest
    foreach ($key in @('HKCU:\Software\Sysinternals', 'HKLM:\SOFTWARE\Sysinternals')) {
        if (-not (Test-Path $key)) { $null = New-Item -Path $key -Force -ErrorAction Stop }
        Set-ItemProperty -Path $key -Name 'EulaAccepted' -Value 1 -Type DWord -Force -ErrorAction Stop
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'InstallSysinternals' -Status 'Completed' -Data $dest | Out-Null }
    [PSCustomObject]@{ Tool = 'Sysinternals'; Status = 'Success'; Details = "Extracted to $dest and EULA accepted" }
}

function Install-CompetitionPackageDirect {
    param(
        [Parameter(Mandatory = $true)][ValidateSet('Firefox', '7Zip', 'WindowsFirewallControl', 'Npcap')][string]$Package,
        [string]$DownloadsDir = 'C:\paladwin\downloads',
        [string]$ActionsFile
    )
    if (-not (Test-PaladwinElevated)) { throw "Installing $Package requires Administrator." }

    $spec = switch ($Package) {
        'Firefox' { @{ Url = 'https://download.mozilla.org/?product=firefox-latest-ssl&os=win64&lang=en-US'; File = 'FirefoxInstaller.exe'; Exe = $null; Args = @('/S') } }
        '7Zip' { @{ Url = 'https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.msi'; File = '7z-x64.msi'; Exe = 'msiexec.exe'; Args = @('/i', '{FILE}', '/qn', '/norestart') } }
        'WindowsFirewallControl' {
            $wfcArgs = if (Get-Service -Name wfcs -ErrorAction SilentlyContinue) { @('-update', '-close') } else { @('-install', '-close') }
            @{ Url = 'https://binisoft.org/download/wfc6setup.exe'; File = 'wfc6setup.exe'; Exe = $null; Args = $wfcArgs }
        }
        'Npcap' { @{ Url = 'https://npcap.com/dist/npcap-1.90.exe'; File = 'npcap-1.90.exe'; Exe = $null; Args = @('/winpcap_mode=yes') } }
    }
    $target = Join-Path $DownloadsDir $spec.File
    Invoke-ToolTransfer -Url $spec.Url -Destination $target
    $exe = if ($spec.Exe) { $spec.Exe } else { $target }
    $argList = @($spec.Args | ForEach-Object { $_.Replace('{FILE}', "`"$target`"") })
    $proc = Start-Process -FilePath $exe -ArgumentList $argList -Wait -PassThru -ErrorAction Stop
    if ($proc.ExitCode -notin 0, 3010) {
        throw "$Package installer exited with code $($proc.ExitCode)."
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind "Install_$Package" -Status 'Completed' -Data @{ ExitCode = $proc.ExitCode } | Out-Null }
    [PSCustomObject]@{ Tool = $Package; Status = 'Success'; Details = "Exit code $($proc.ExitCode)" }
}

function Invoke-FullShedInstallsScript {
    param(
        [Parameter(Mandatory = $true)][string]$PaladwinRoot,
        [switch]$Branch
    )
    $path = Join-Path $PaladwinRoot 'shed-scripts\shed-installs.ps1'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Fallback script missing: $path"
    }
    $argsList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$path`"")
    if ($Branch) { $argsList += '-Branch' }
    $windowsPs = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $proc = Start-Process -FilePath $windowsPs -ArgumentList $argsList -Wait -PassThru -ErrorAction Stop
    [PSCustomObject]@{ Script = $path; ExitCode = $proc.ExitCode }
}

Export-ModuleMember -Function @(
    'Get-ToolInstallStatus',
    'Expand-PaladwinArchive',
    'Invoke-ToolTransfer',
    'Install-SysinternalsSuite',
    'Install-CompetitionPackageDirect',
    'Invoke-FullShedInstallsScript'
)
