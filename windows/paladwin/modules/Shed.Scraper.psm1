#Requires -Version 5.1

Set-StrictMode -Version Latest

# ==============================================================================
# PERSISTENCE & ARTIFACT INVENTORY + GUARDED REMEDIATION (from shed-scraper.ps1)
# ==============================================================================

function Get-ScraperPathKey {
    param([string]$Path)
    [Environment]::ExpandEnvironmentVariables($Path).Replace('/', '\').TrimEnd('\').ToLowerInvariant()
}

function Test-ScraperPathWithin {
    param([string]$Path, [string]$Root)
    if (-not $Root) { return $false }
    $pathKey = Get-ScraperPathKey $Path
    $rootKey = Get-ScraperPathKey $Root
    return $pathKey -eq $rootKey -or $pathKey.StartsWith($rootKey + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Test-ScraperLinkedPath {
    param([string]$Path)
    if (-not (Test-PaladwinWindows)) { return $false }
    $current = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    while ($null -ne $current) {
        if (($current.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $current.LinkType) { return $true }
        $current = if ($current -is [IO.DirectoryInfo]) { $current.Parent } else { $current.Directory }
    }
    return $false
}

function Get-ScraperFileEvidence {
    param([Parameter(Mandatory = $true)][string]$Path)
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    $signature = 'Unknown'; $signer = ''
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if ($sig) {
            $signature = [string]$sig.Status
            if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate.Subject }
        }
    } catch {}
    [PSCustomObject]@{ Hash = $hash; Signature = $signature; Signer = $signer }
}

function Get-ScraperFiles {
    param([string[]]$Roots, [string[]]$ExcludedRoots, [string[]]$Extensions)
    $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $pending = [Collections.Generic.Stack[string]]::new()
    foreach ($root in $Roots) { if ($root) { $pending.Push($root) } }
    while ($pending.Count) {
        $directory = $pending.Pop()
        if (-not $visited.Add((Get-ScraperPathKey $directory))) { continue }
        if (@($ExcludedRoots | Where-Object { Test-ScraperPathWithin $directory $_ }).Count) { continue }
        try {
            if (Test-ScraperLinkedPath $directory) { continue }
            $children = @(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop)
        } catch { continue }
        foreach ($item in $children) {
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.LinkType) { continue }
            if ($item.PSIsContainer) { $pending.Push($item.FullName) }
            elseif ($item.Extension.ToLowerInvariant() -in $Extensions) { $item }
        }
    }
}

function Get-ScraperQuickSummary {
    return (Invoke-ScraperCollection -ScanScope Skip).Findings
}

function Invoke-ScraperCollection {
    param(
        [ValidateSet('Hotspots', 'FullDrive', 'Custom', 'Skip')][string]$ScanScope = 'Hotspots',
        [string]$CustomRoot,
        [string]$ReportDirectory
    )
    if (-not (Test-PaladwinElevated)) { throw 'Scraper collection requires Administrator.' }

    $findings = [Collections.Generic.List[object]]::new()
    $references = [Collections.Generic.List[string]]::new()
    $taskTargets = @{}; $registryTargets = @{}
    $depsComplete = $true
    $toolsDir = Join-Path $env:SystemDrive 'paladwin'
    $protectedRoots = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432, $env:ProgramData, $toolsDir) + @($env:PSModulePath -split ';') | Where-Object { $_ }

    $addFinding = {
        param($Category, $Name, $Path, $Details, $Severity = 'INFO', $Hash = '', $Signature = '', $Signer = '')
        $f = [PSCustomObject]@{
            ID = ($findings.Count + 1); Timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            Category = $Category; Severity = $Severity; Name = (ConvertTo-PaladwinSafeText $Name -SingleLine)
            Path = (ConvertTo-PaladwinSafeText $Path -SingleLine); Hash = $Hash; Signature = $Signature
            Signer = (ConvertTo-PaladwinSafeText $Signer -SingleLine); Details = (ConvertTo-PaladwinSafeText $Details)
            Action = 'Reported only'
        }
        $findings.Add($f)
        return $f
    }

    foreach ($class in @('Win32_Process', 'Win32_Service')) {
        try {
            foreach ($item in @(Get-CimInstance -ClassName $class -ErrorAction Stop)) {
                if ($class -eq 'Win32_Service') {
                    $svcSummary = [ordered]@{
                        Name      = [string]$item.Name
                        Display   = [string]$item.DisplayName
                        PathName  = [string]$item.PathName
                        StartName = [string]$item.StartName
                        StartMode = [string]$item.StartMode
                        State     = [string]$item.State
                    }
                    $null = & $addFinding 'ServiceConfiguration' $item.Name $item.PathName ($svcSummary | ConvertTo-Json -Depth 2 -Compress) 'REVIEW'
                }
                $refs = if ($class -eq 'Win32_Process') { @($item.ExecutablePath, $item.CommandLine) } else { @($item.PathName) }
                foreach ($r in $refs) { if ($r) { $references.Add([Environment]::ExpandEnvironmentVariables($r)) } }
            }
        } catch { $depsComplete = $false; $null = & $addFinding 'CollectionGap' $class $class $_.Exception.Message 'WARN' }
    }

    $historyPattern = '(?i)\b(wget|curl|Invoke-WebRequest|iwr|certutil|bitsadmin|downloadstring|iex|frombase64string|encodedcommand|tcpclient|ncat|socat|mimikatz|chisel|ngrok|ligolo|meterpreter)\b|(?:^|\s)-enc(?:odedcommand)?\b'
    $profiles = @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
    foreach ($prof in $profiles) {
        $hp = Join-Path $prof.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        if (Test-Path -LiteralPath $hp) {
            try {
                $ln = 0
                foreach ($line in @(Get-Content -LiteralPath $hp -ErrorAction Stop)) {
                    $ln++
                    if ($line -match $historyPattern) { $null = & $addFinding 'PSHistory' $prof.Name "$hp : $ln" $line 'REVIEW' }
                }
            } catch {}
        }
    }

    $startupKeys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
    )
    foreach ($key in $startupKeys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        try {
            $props = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -in @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')) { continue }
                if ($key -like '*\Winlogon' -and $p.Name -notin @('Shell', 'Userinit')) { continue }
                $references.Add([Environment]::ExpandEnvironmentVariables([string]$p.Value))
                $null = & $addFinding 'RegistryStartup' $p.Name $key ([string]$p.Value) 'REVIEW'
            }
        } catch { $depsComplete = $false }
    }

    try {
        foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
            $acts = @($t.Actions | ForEach-Object {
                $exec = if ($_.PSObject.Properties['Execute']) { [string]$_.Execute } else { '' }
                $arg = if ($_.PSObject.Properties['Arguments']) { [string]$_.Arguments } else { '' }
                "$exec $arg".Trim()
            })
            foreach ($a in $acts) { if ($a) { $references.Add($a) } }
            $sev = if (($acts -join ' ') -match $historyPattern -or $t.TaskPath -notlike '\Microsoft\*') { 'REVIEW' } else { 'INFO' }
            $f = & $addFinding 'ScheduledTask' $t.TaskName "$($t.TaskPath)$($t.TaskName)" "State: $($t.State); Principal: $($t.Principal.UserId); Actions: $($acts -join ' | ')" $sev
            try { $def = Export-ScheduledTask -InputObject $t -ErrorAction Stop } catch { $def = $null }
            $taskTargets[$f.ID] = [PSCustomObject]@{ TaskName = $t.TaskName; TaskPath = $t.TaskPath; Definition = $def }
        }
    } catch { $depsComplete = $false }

    $getCimProp = {
        param($Obj, [string]$PropName)
        if ($Obj -and $Obj.PSObject.Properties[$PropName] -and $null -ne $Obj.$PropName) { [string]$Obj.$PropName } else { '' }
    }
    foreach ($class in @('CommandLineEventConsumer', 'ActiveScriptEventConsumer', '__EventFilter', '__FilterToConsumerBinding')) {
        try {
            foreach ($item in @(Get-CimInstance -Namespace root\subscription -ClassName $class -ErrorAction Stop)) {
                $wmiName = & $getCimProp $item 'Name'
                $wmiSummary = [ordered]@{
                    Name                = $wmiName
                    ExecutablePath      = (& $getCimProp $item 'ExecutablePath')
                    CommandLineTemplate = (& $getCimProp $item 'CommandLineTemplate')
                    ScriptingEngine     = (& $getCimProp $item 'ScriptingEngine')
                    ScriptText          = (& $getCimProp $item 'ScriptText')
                    Query               = (& $getCimProp $item 'Query')
                    Filter              = (& $getCimProp $item 'Filter')
                    Consumer            = (& $getCimProp $item 'Consumer')
                }
                $detail = $wmiSummary | ConvertTo-Json -Compress -Depth 2
                $null = & $addFinding 'WMI' $wmiName "root\subscription:$class" $detail 'REVIEW'
            }
        } catch { $depsComplete = $false }
    }

    foreach ($base in @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node')) {
        $ifeo = "$base\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
        if (Test-Path -LiteralPath $ifeo) {
            try {
                foreach ($sub in @(Get-ChildItem -LiteralPath $ifeo -ErrorAction Stop)) {
                    $val = $sub.GetValue('Debugger', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($null -ne $val) {
                        $f = & $addFinding 'IFEODebugger' 'Debugger' $sub.PSPath ([string]$val) 'REVIEW'
                        $registryTargets[$f.ID] = [PSCustomObject]@{ Path = $sub.PSPath; Name = 'Debugger'; Value = $val; Kind = [string]$sub.GetValueKind('Debugger') }
                    }
                }
            } catch { $depsComplete = $false }
        }
    }
    foreach ($name in @('sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe')) {
        $p = Join-Path $env:SystemRoot "System32\$name"
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try {
            $ev = Get-ScraperFileEvidence $p
            $orig = [string](Get-Item -LiteralPath $p).VersionInfo.OriginalFilename
            $sev = if ($ev.Signature -ne 'Valid' -or [IO.Path]::GetFileName($orig) -ine $name) { 'WARN' } else { 'INFO' }
            $null = & $addFinding 'SystemBinary' $name $p "OriginalFilename: $orig" $sev $ev.Hash $ev.Signature $ev.Signer
        } catch {}
    }
    foreach ($logName in @('Security', 'System', 'Application', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TaskScheduler/Operational')) {
        try {
            $info = Get-WinEvent -ListLog $logName -ErrorAction Stop
            $sev = if (-not $info.IsEnabled -or $info.MaximumSizeInBytes -lt 32MB) { 'REVIEW' } else { 'INFO' }
            $null = & $addFinding 'EventLogConfiguration' $logName $logName "Enabled=$($info.IsEnabled); MaxBytes=$($info.MaximumSizeInBytes); Records=$($info.RecordCount)" $sev
        } catch {}
    }

    $roots = @()
    if ($ScanScope -eq 'FullDrive') { $roots = @("$env:SystemDrive\") }
    elseif ($ScanScope -eq 'Custom' -and $CustomRoot) { $roots = @((Get-Item -LiteralPath $CustomRoot -Force -ErrorAction Stop).FullName) }
    elseif ($ScanScope -eq 'Hotspots') {
        $roots = @((Join-Path $env:SystemRoot 'Temp'), (Join-Path $env:SystemDrive 'Temp'), (Join-Path $env:SystemDrive 'PerfLogs'), $env:ProgramData)
        foreach ($prof in $profiles) { $roots += @('Desktop', 'Downloads', 'AppData\Local', 'AppData\Roaming') | ForEach-Object { Join-Path $prof.FullName $_ } }
    }
    $roots = @($roots | Where-Object { Test-Path -LiteralPath $_ -PathType Container })
    $excluded = @($toolsDir, (Join-Path $env:SystemRoot 'WinSxS'), (Join-Path $env:SystemRoot 'servicing'), (Join-Path $env:SystemRoot 'Installer'))
    $exts = @('.exe', '.ps1', '.psm1', '.psd1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.scr', '.jar', '.py')
    foreach ($file in (Get-ScraperFiles $roots $excluded $exts)) {
        try {
            $ev = Get-ScraperFileEvidence $file.FullName
            $sev = if ($ev.Signature -eq 'Valid') { 'INFO' } else { 'REVIEW' }
            $null = & $addFinding 'Filesystem' $file.Name $file.FullName "Size: $($file.Length)" $sev $ev.Hash $ev.Signature $ev.Signer
        } catch {}
    }

    if ($ReportDirectory) {
        $null = Initialize-PaladwinDirectory $ReportDirectory -Private
        $findings | Export-Csv -LiteralPath (Join-Path $ReportDirectory 'findings.csv') -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        $findings | Export-Clixml -LiteralPath (Join-Path $ReportDirectory 'findings.xml') -ErrorAction Stop
    }

    [PSCustomObject]@{
        Findings             = $findings.ToArray()
        DependenciesComplete = $depsComplete
        References           = $references.ToArray()
        ProtectedRoots       = $protectedRoots
        TaskTargets          = $taskTargets
        RegistryTargets      = $registryTargets
        ReportDirectory      = $ReportDirectory
    }
}

function Get-ScraperQuarantineDecision {
    param($Finding, $CollectionResult)
    $reason = ''
    try {
        if ($Finding.Category -ne 'Filesystem') {
            return [PSCustomObject]@{ Allowed = $false; Reason = 'Only Filesystem findings can be quarantined.' }
        }
        $file = Get-Item -LiteralPath $Finding.Path -Force -ErrorAction Stop
        $allowed = @('.exe', '.ps1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.scr', '.jar', '.py')
        if ($file.PSIsContainer -or $file.Extension.ToLowerInvariant() -notin $allowed) { $reason = 'Non-executable/non-script files are report-only.' }
        if (Test-ScraperLinkedPath $file.FullName) { $reason = 'Linked/junction path is report-only.' }
        foreach ($root in $CollectionResult.ProtectedRoots) {
            if (Test-ScraperPathWithin $file.FullName $root) { $reason = "Protected directory: $root"; break }
        }
        if (-not $CollectionResult.DependenciesComplete) { $reason = 'Dependency inventory incomplete; quarantine blocked.' }
        $fileKey = Get-ScraperPathKey $file.FullName
        $namePat = '(?i)(?<![\w.])' + [regex]::Escape($file.Name) + '(?=$|[\s"'';,])'
        foreach ($ref in $CollectionResult.References) {
            if ((Get-ScraperPathKey $ref).Contains($fileKey) -or $ref -match $namePat) {
                $reason = 'Referenced by active process, service, task, or startup entry.'; break
            }
        }
        if (-not $Finding.Hash -or $Finding.Signature -eq 'Unknown') { $reason = 'Original hash/signature unavailable.' }
        if ($Finding.Signature -eq 'Valid') { $reason = 'Validly signed file: report-only.' }
    } catch { $reason = $_.Exception.Message }
    [PSCustomObject]@{ Allowed = (-not [bool]$reason); Reason = $reason }
}

function Invoke-ScraperQuarantine {
    param(
        [Parameter(Mandatory = $true)]$Finding,
        [Parameter(Mandatory = $true)]$CollectionResult,
        [Parameter(Mandatory = $true)][string]$QuarantineDirectory,
        [string]$ActionsFile
    )
    $decision = Get-ScraperQuarantineDecision $Finding $CollectionResult
    if (-not $decision.Allowed) { throw "Quarantine blocked: $($decision.Reason)" }
    $null = Initialize-PaladwinDirectory $QuarantineDirectory -Private
    $dest = Join-Path $QuarantineDirectory ("$([guid]::NewGuid())-$([IO.Path]::GetFileName($Finding.Path)).quarantine")
    $backup = "$dest.backup"
    [IO.File]::Copy($Finding.Path, $backup, $false)
    if ((Get-FileHash -LiteralPath $backup -Algorithm SHA256 -ErrorAction Stop).Hash -ne $Finding.Hash) { throw 'Recovery copy hash mismatch.' }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'Quarantine' -Status 'Prepared' -Data @{ Original = $Finding.Path; Dest = $dest; Backup = $backup; Hash = $Finding.Hash } | Out-Null }
    Move-Item -LiteralPath $Finding.Path -Destination $dest -ErrorAction Stop
    if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256 -ErrorAction Stop).Hash -ne $Finding.Hash) { throw 'Moved file verification failed.' }
    $Finding.Action = 'Quarantined (recovery copy retained)'
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'Quarantine' -Status 'Completed' -Data @{ Original = $Finding.Path; Dest = $dest } | Out-Null }
    [PSCustomObject]@{ OriginalPath = $Finding.Path; QuarantinePath = $dest; RecoveryCopy = $backup }
}

function Invoke-ScraperTaskDisable {
    param(
        [Parameter(Mandatory = $true)]$Finding,
        [Parameter(Mandatory = $true)]$CollectionResult,
        [Parameter(Mandatory = $true)][string]$BackupDirectory,
        [string]$ActionsFile
    )
    $task = $CollectionResult.TaskTargets[$Finding.ID]
    if (-not $task -or $task.TaskPath -like '\Microsoft\*') { throw 'Platform tasks and unavailable definitions cannot be disabled here.' }
    $matches = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskName -eq $task.TaskName -and $_.TaskPath -eq $task.TaskPath })
    if ($matches.Count -ne 1) { throw 'Task no longer resolves uniquely.' }
    $xml = Export-ScheduledTask -InputObject $matches[0] -ErrorAction Stop
    if (-not $task.Definition -or $xml -cne $task.Definition) { throw 'Task XML changed since collection; rescan first.' }
    $null = Initialize-PaladwinDirectory $BackupDirectory -Private
    $backupPath = Join-Path $BackupDirectory "task-$($Finding.ID)-$([guid]::NewGuid()).xml"
    Set-Content -LiteralPath $backupPath -Value $xml -Encoding Unicode -ErrorAction Stop
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'DisableTask' -Status 'Prepared' -Data @{ Task = "$($task.TaskPath)$($task.TaskName)"; Backup = $backupPath } | Out-Null }
    Disable-ScheduledTask -InputObject $matches[0] -ErrorAction Stop | Out-Null
    $Finding.Action = 'Task disabled (XML backup saved)'
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'DisableTask' -Status 'Completed' -Data @{ Task = "$($task.TaskPath)$($task.TaskName)" } | Out-Null }
    [PSCustomObject]@{ Task = "$($task.TaskPath)$($task.TaskName)"; BackupPath = $backupPath }
}

function Invoke-ScraperDebuggerRemoval {
    param(
        [Parameter(Mandatory = $true)]$Finding,
        [Parameter(Mandatory = $true)]$CollectionResult,
        [string]$ActionsFile
    )
    if ($Finding.Category -ne 'IFEODebugger' -or -not $CollectionResult.RegistryTargets.ContainsKey($Finding.ID)) {
        throw 'Finding is not a removable collected IFEO Debugger value.'
    }
    $target = $CollectionResult.RegistryTargets[$Finding.ID]
    $key = Get-Item -LiteralPath $target.Path -ErrorAction Stop
    $curr = $key.GetValue($target.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($curr -cne $target.Value -or [string]$key.GetValueKind($target.Name) -ne $target.Kind) { throw 'Registry value changed since collection.' }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'RemoveIFEODebugger' -Status 'Prepared' -Data $target | Out-Null }
    Remove-ItemProperty -LiteralPath $target.Path -Name $target.Name -ErrorAction Stop
    $Finding.Action = 'IFEO Debugger removed'
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'RemoveIFEODebugger' -Status 'Completed' -Data $target.Path | Out-Null }
}

function Get-FallbackScriptInventory {
    param([Parameter(Mandatory = $true)][string]$PaladwinRoot)
    $scriptsDir = Join-Path $PaladwinRoot 'shed-scripts'
    foreach ($name in @('shed-dns.ps1', 'shed-hardening.ps1', 'shed-installs.ps1', 'shed-scraper.ps1')) {
        $fullPath = Join-Path $scriptsDir $name
        $exists = Test-Path -LiteralPath $fullPath -PathType Leaf
        $len = if ($exists) { (Get-Item -LiteralPath $fullPath -Force).Length } else { 0 }
        $hash = if ($exists) { (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash } else { '' }
        [PSCustomObject]@{ Name = $name; Exists = $exists; Bytes = $len; Path = $fullPath; SHA256 = $hash }
    }
}

Export-ModuleMember -Function @(
    'Get-ScraperPathKey',
    'Test-ScraperPathWithin',
    'Test-ScraperLinkedPath',
    'Get-ScraperFileEvidence',
    'Get-ScraperFiles',
    'Get-ScraperQuickSummary',
    'Invoke-ScraperCollection',
    'Get-ScraperQuarantineDecision',
    'Invoke-ScraperQuarantine',
    'Invoke-ScraperTaskDisable',
    'Invoke-ScraperDebuggerRemoval',
    'Get-FallbackScriptInventory'
)
