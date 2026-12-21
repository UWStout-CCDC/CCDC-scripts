#Requires -Version 7.6

<#
.SYNOPSIS
Paladwin: unified PowerShell 7 dashboard and workflow console for AD-DNS and MSSQL servers.
.DESCRIPTION
Imports all Shed.* modules under .\modules, collects a shared startup session
context (role verification + internal CIDR + optional role settings), and
launches either the Terminal.Gui v2 boxed dashboard (via PSTui) or the fast,
non-blocking Unicode-boxed console dashboard.

Switching views and scrolling use cached state and respond immediately;
slow inventories refresh only on startup or explicit [R] Refresh while the
bounded Monitor RunspacePool updates live rows in the background.
#>
[CmdletBinding()]
param(
    [string]$InternalCidr,
    [string]$DomainName,
    [string[]]$SqlTcpPorts = @('1433'),
    [switch]$SqlBrowser,
    [string]$WebProbeUrl,
    [string]$DependencyPath,
    [switch]$Snapshot,
    [string]$SnapshotDirectory,
    [switch]$ConsoleFallback
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$script:PaladwinRoot = $PSScriptRoot
$script:ModulesDir = Join-Path $script:PaladwinRoot 'modules'
$script:GuiLoadError = $null
foreach ($moduleName in @('Shed.Core.psm1', 'Shed.Monitor.psm1', 'Shed.Hardening.psm1', 'Shed.Dns.psm1', 'Shed.Scraper.psm1', 'Shed.Installs.psm1')) {
    $modulePath = Join-Path $script:ModulesDir $moduleName
    if (-not (Test-Path -LiteralPath $modulePath -PathType Leaf)) {
        throw "Required Paladwin module not found: $modulePath"
    }
    Import-Module -Name $modulePath -Force -DisableNameChecking -ErrorAction Stop
}

$script:Workspace = Get-PaladwinWorkspace

function Read-PaladwinSessionContext {
    param(
        [Parameter(Mandatory = $true)]$HostProfile,
        [string]$PresetCidr,
        [string]$PresetDomain,
        [string[]]$PresetSqlPorts = @('1433'),
        [bool]$PresetSqlBrowser = $false,
        [string]$PresetWebUrl = ''
    )
    Write-Host "`n== Paladwin Startup Configuration ==" -ForegroundColor Cyan
    Write-Host "Host   : $($HostProfile.HostName)"
    Write-Host "Role   : $($HostProfile.Profile)"
    Write-Host "IPv4   : $($HostProfile.IPv4Addresses -join ', ')"

    $cidr = $PresetCidr
    while ($true) {
        if (-not $cidr) {
            $cidr = (Read-Host 'Internal IPv4 network in CIDR notation (/8, /16, /24, e.g. 172.20.240.0/24)').Trim()
        }
        try {
            $null = Resolve-PaladwinNetworkCidr $cidr
            break
        } catch {
            Write-Host $_ -ForegroundColor Yellow
            $cidr = $null
        }
    }

    $domain = $PresetDomain
    $sqlPorts = @($PresetSqlPorts)
    $sqlBrowserFlag = $PresetSqlBrowser

    if ($HostProfile.Profile -eq 'AD-DNS') {
        $suggested = if ($HostProfile.Domain) { $HostProfile.Domain.ToLowerInvariant() } else { '' }
        if (-not $domain) {
            $prompt = if ($suggested) { "AD DNS domain (Enter = $suggested)" } else { 'AD DNS domain' }
            $ans = (Read-Host $prompt).Trim()
            $domain = if ($ans) { $ans } else { $suggested }
        }
    } else {
        if (-not $PresetCidr) {
            $pAns = (Read-Host "MSSQL TCP port(s), comma-separated (Enter = $($sqlPorts -join ','))").Trim()
            if ($pAns) { $sqlPorts = @($pAns -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            $bAns = (Read-Host 'Require internal SQL Browser UDP 1434? [Y/N] (Enter = N)').Trim().ToUpperInvariant()
            $sqlBrowserFlag = $bAns -in @('Y', 'YES')
        }
    }

    $web = $PresetWebUrl
    if (-not $PresetCidr -and -not $web) {
        $web = (Read-Host 'Optional connectivity probe URL (e.g. https://example.com; blank skips)').Trim()
    }

    New-PaladwinSessionContext -HostProfile $HostProfile -InternalCidr $cidr -DomainName $domain -SqlTcpPorts $sqlPorts -SqlBrowser $sqlBrowserFlag -WebProbeUrl $web
}

function Get-PaladwinState {
    param($SessionContext, $MonitorState, [switch]$ShowProgress)
    $steps = [Collections.Generic.List[string]]::new()
    $stepLog = { param($Msg) if ($ShowProgress) { Write-Host "  ... $Msg" -ForegroundColor DarkCyan } $steps.Add($Msg) }

    & $stepLog 'Host profile & network'
    $hp = Get-PaladwinHostProfile
    & $stepLog 'Firewall rules & visualization'
    $fwSummary = Get-FirewallQuickSummary
    $fwVis = Get-FirewallRuleVisualization -SessionContext $SessionContext
    & $stepLog 'Services, WinRM & audit policy'
    $winrm = Get-WinRmConfiguration
    $services = @(Get-ServiceHardeningInventory)
    $auditPol = @(Get-AuditPolicyStatus)
    $hostsOverrides = @(Get-HostsFileOverrides)
    & $stepLog 'DNS status & probes'
    $dns = if ($hp.Profile -eq 'AD-DNS' -or $hp.HasDnsRole) { Get-DnsStatusSummary } else { $null }
    $dnsProbes = if ($SessionContext.DomainName) { @(Invoke-DnsQuickProbes -DomainName $SessionContext.DomainName) } else { @() }
    & $stepLog 'Persistence triage & backups'
    $scraper = @(Get-ScraperQuickSummary)
    $tools = @(Get-ToolInstallStatus -InstallDir $script:Workspace.BaseDirectory)
    $backups = @(Get-PaladwinBackups -BackupsDirectory $script:Workspace.BackupsDirectory)
    $fallbacks = @(Get-FallbackScriptInventory -PaladwinRoot $script:PaladwinRoot)
    $monitorRows = if ($MonitorState) { @(Get-MonitorRows -State $MonitorState) } else { @() }
    $monitorActivity = if ($MonitorState) { @($MonitorState.Activity) } else { @() }

    [PSCustomObject]@{
        CollectedUtc    = [DateTimeOffset]::UtcNow.ToString('o')
        SessionContext  = $SessionContext
        HostProfile     = $hp
        FirewallSummary = $fwSummary
        FirewallView    = $fwVis
        WinRm           = $winrm
        Services        = $services
        AuditPolicy     = $auditPol
        HostsOverrides  = $hostsOverrides
        Dns             = $dns
        DnsProbes       = $dnsProbes
        Scraper         = $scraper
        Tools           = $tools
        Backups         = $backups
        Fallbacks       = $fallbacks
        MonitorRows     = $monitorRows
        MonitorActivity = $monitorActivity
    }
}

function Update-PaladwinStateMonitorOnly {
    param($State, $MonitorState)
    if ($State -and $MonitorState) {
        $State.MonitorRows = @(Get-MonitorRows -State $MonitorState)
        $State.MonitorActivity = @($MonitorState.Activity)
    }
}

function Export-PaladwinSnapshot {
    param([object]$State, [string]$OutDirectory)
    $dir = if ($OutDirectory) { Initialize-PaladwinDirectory $OutDirectory -Private } else { $script:Workspace.LogsDirectory }
    $path = Join-Path $dir ("paladwin-snapshot-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
    # Export a clean summary without circular/deep CIM references so JSON stays compact & warning-free.
    $exportObj = [ordered]@{
        CollectedUtc    = $State.CollectedUtc
        HostProfile     = $State.HostProfile
        SessionContext  = [ordered]@{
            Profile      = $State.SessionContext.Profile
            InternalCidr = $State.SessionContext.InternalCidr
            DomainName   = $State.SessionContext.DomainName
            SqlTcpPorts  = $State.SessionContext.SqlTcpPorts
            SqlBrowser   = $State.SessionContext.SqlBrowser
            WebProbeUrl  = $State.SessionContext.WebProbeUrl
        }
        FirewallProfiles = $State.FirewallSummary.Profiles
        FirewallCounts   = [ordered]@{
            HardeningRules = $State.FirewallSummary.HardeningRuleCount
            ScopeConflicts = $State.FirewallView.ScopeConflicts.Count
            ScoredBlocks   = $State.FirewallView.ScoredBlocks.Count
            EditableLegacy = $State.FirewallView.EditableLegacy.Count
        }
        Services        = $State.Services
        AuditPolicy     = $State.AuditPolicy
        HostsOverrides  = $State.HostsOverrides
        DnsProbes       = $State.DnsProbes
        ScraperCount    = @($State.Scraper).Count
        Tools           = $State.Tools
        Backups         = $State.Backups
        Fallbacks       = $State.Fallbacks
        MonitorRows     = $State.MonitorRows
        MonitorActivity = $State.MonitorActivity
    }
    $exportObj | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop
    return $path
}

function Resolve-PaladwinGui {
    param([string]$ExplicitPath)
    $script:GuiLoadError = $null
    $candidates = @()
    if ($ExplicitPath) { $candidates += $ExplicitPath }
    $localDep = Join-Path $script:PaladwinRoot 'deps\PSTui\1.0.0\PSTui.psd1'
    if (Test-Path -LiteralPath $localDep -PathType Leaf) { $candidates += $localDep }
    $installed = Get-Module -ListAvailable PSTui -ErrorAction SilentlyContinue | Sort-Object Version -Descending | Select-Object -First 1
    if ($installed) { $candidates += $installed.Path }

    if (-not $candidates.Count) {
        $script:GuiLoadError = 'PSTui module not found under .\deps\PSTui\1.0.0 or PSModulePath.'
        return $false
    }

    foreach ($candidate in $candidates) {
        try {
            if (Test-Path -LiteralPath $candidate -PathType Container) {
                $manifest = Join-Path $candidate 'PSTui.psd1'
                if (Test-Path -LiteralPath $manifest -PathType Leaf) { $candidate = $manifest }
            }
            if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
            Import-Module -Name $candidate -Force -ErrorAction Stop
            $loaded = [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Terminal.Gui' } | Select-Object -First 1
            if ($loaded -and ('Terminal.Gui.App.Application' -as [type])) { return $true }
            $script:GuiLoadError = "Imported $candidate, but Terminal.Gui.App.Application type was unavailable."
        } catch {
            $script:GuiLoadError = "Failed loading ${candidate}: $($_.Exception.Message)"
        }
    }
    return $false
}

function Format-BoxText {
    param([string]$Text, [int]$MaxWidth)
    $safe = ConvertTo-PaladwinSafeText $Text -SingleLine
    if ($MaxWidth -lt 4) { return $safe }
    if ($safe.Length -gt $MaxWidth) {
        return $safe.Substring(0, $MaxWidth - 1) + '…'
    }
    return $safe
}

function New-BoxLines {
    param(
        [string]$Title,
        [string[]]$Lines,
        [int]$Width,
        [int]$MaxBodyLines = 8
    )
    $inner = [Math]::Max(8, $Width - 4)
    $header = "─ $Title "
    if ($header.Length -gt ($Width - 2)) { $header = $header.Substring(0, [Math]::Max(0, $Width - 2)) }
    $top = '┌' + $header.PadRight($Width - 2, '─') + '┐'
    $bottom = '└' + ('─' * ($Width - 2)) + '┘'
    $out = [Collections.Generic.List[string]]::new()
    $out.Add($top)
    $body = @($Lines | Select-Object -First $MaxBodyLines)
    for ($i = 0; $i -lt $MaxBodyLines; $i++) {
        $text = if ($i -lt $body.Count) { Format-BoxText $body[$i] $inner } else { '' }
        $out.Add('│ ' + $text.PadRight($inner) + ' │')
    }
    $out.Add($bottom)
    return $out.ToArray()
}

function Merge-BoxColumns {
    param([string[]]$Left, [string[]]$Right, [string]$Gap = '  ')
    $rows = [Math]::Max($Left.Count, $Right.Count)
    $lw = if ($Left.Count) { $Left[0].Length } else { 0 }
    for ($i = 0; $i -lt $rows; $i++) {
        $l = if ($i -lt $Left.Count) { $Left[$i] } else { ' ' * $lw }
        $r = if ($i -lt $Right.Count) { $Right[$i] } else { '' }
        "$l$Gap$r"
    }
}

function Get-SectionLines {
    param([object]$State, [string]$Section)
    switch ($Section) {
        'Overview' {
            $hp = $State.HostProfile
            $svcBad = @($State.Services | Where-Object { ($_.Group -eq 'Essential' -and $_.Status -ne 'Running') -or ($_.Group -eq 'RemoteAccess' -and $_.Status -eq 'Running') }).Count
            $apOk = @($State.AuditPolicy | Where-Object Compliant).Count
            $apTot = @($State.AuditPolicy).Count
            $probeOk = @($State.DnsProbes | Where-Object Passed).Count
            $probeTot = @($State.DnsProbes).Count
            @(
                "Host       : $($hp.HostName) ($($hp.Profile)) | OS: $($hp.OS)"
                "CIDR       : $($State.SessionContext.InternalCidr) | Domain: $($State.SessionContext.DomainName)"
                "IPv4 / GW  : $($hp.IPv4Addresses -join ', ') | GW $($hp.Gateways -join ', ')"
                "Services   : $($State.Services.Count) tracked ($svcBad attention)"
                "Firewall   : $($State.FirewallView.ScopeConflicts.Count) scope conflicts | $($State.FirewallView.ScoredBlocks.Count) scored blocks | $($State.FirewallView.EditableLegacy.Count) editable legacy"
                "AuditPol   : $apOk/$apTot compliant | Hosts overrides: $($State.HostsOverrides.Count)"
                "DNS        : $(if ($State.Dns) { "$($State.Dns.Zones.Count) zones" } else { 'Not installed' }) | Probes: $probeOk/$probeTot PASS"
                "Scraper    : $($State.Scraper.Count) findings | Backups: $($State.Backups.Count)"
                "Tools      : $(@($State.Tools | Where-Object Installed).Count)/$($State.Tools.Count) installed"
            )
        }
        'Live Monitor' {
            @($State.MonitorRows | ForEach-Object {
                "[{0,-7}] [{1,-13}] {2} : {3}" -f $_.Status, $_.Section, $_.Name, $_.Summary
            })
        }
        'Overview & Net' {
            $hp = $State.HostProfile
            @(
                "Host       : $($hp.HostName) (Role: $($hp.Profile))"
                "CIDR       : $($State.SessionContext.InternalCidr) (Reverse: $($State.SessionContext.Network.ReverseZone))"
                "Domain     : $($State.SessionContext.DomainName)"
                "IPv4       : $($hp.IPv4Addresses -join ', ')"
                "Gateway    : $($hp.Gateways -join ', ')"
                "DNS Client : $($hp.DnsServers -join ', ')"
                "Hosts File : $(if ($State.HostsOverrides.Count) { "$($State.HostsOverrides.Count) active entry(ies)" } else { 'Clean' })"
                ''
                '--- Listening TCP Ports ---'
            ) + @($hp.ListeningPorts | ForEach-Object { "  $($_.LocalAddress):$($_.LocalPort)  ($($_.Process))" }) + @(
                ''
                "--- Active Non-Loopback Connections ($($hp.ConnectionsCount)) ---"
            ) + @($hp.ActiveConnections | ForEach-Object { "  :$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort) ($($_.Process))" })
        }
        'Firewall View' {
            $fv = $State.FirewallView
            @(
                '--- Profiles ---'
            ) + @($fv.Profiles | ForEach-Object { "  $($_.Name): Enabled=$($_.Enabled) In=$($_.DefaultInbound) Out=$($_.DefaultOutbound)" }) + @(
                "Scope Conflicts : $($fv.ScopeConflicts.Count) | Scored Blocks: $($fv.ScoredBlocks.Count) | Editable Legacy: $($fv.EditableLegacy.Count)"
                ''
                '--- Active Rules ---'
            ) + @($fv.Rows | ForEach-Object {
                $flagText = if ($_.Flag) { " [$($_.Flag)]" } else { '' }
                "  $($_.Action.PadRight(5)) | $($_.Direction.PadRight(8)) | $($_.Category.PadRight(16)) | Port=$($_.LocalPort.PadRight(9)) | $($_.DisplayName)$flagText"
            })
        }
        'Hardening & AuditPol' {
            $w = $State.WinRm
            @('--- Services ---') +
            @($State.Services | ForEach-Object { "  [$($_.Group.PadRight(12))] $($_.Name.PadRight(15)) : $($_.Status) ($($_.StartType))" }) +
            @('', "WinRM: $($w.ServiceStatus) ($($w.ServiceStartType)) | Unenc=$($w.AllowUnencrypted) | Basic=$($w.ServiceBasicAuth) | CBT=$($w.CbtHardeningLevel)", '', '--- Audit Policy ---') +
            @($State.AuditPolicy | ForEach-Object {
                $mark = if ($_.Compliant) { 'OK ' } else { 'GAP' }
                "  [$mark] $($_.Subcategory.PadRight(28)) : $($_.Setting)"
            })
        }
        'DNS' {
            if (-not $State.Dns) {
                @('DNS role is not installed on this host.')
            } else {
                $d = $State.Dns
                @('--- DNS Services ---') +
                @($d.Services | ForEach-Object { "  $($_.Name.PadRight(10)) : $($_.Status) ($($_.StartType))" }) +
                @('', '--- Zones ---') +
                @($d.Zones | ForEach-Object { "  $($_.ZoneName) | $($_.ZoneType) | DS=$($_.IsDsIntegrated) | Update=$($_.DynamicUpdate) | Paused=$($_.IsPaused)" }) +
                @('', "Forwarders : $($d.Forwarders -join ', ')", '', '--- Probes ---') +
                @($State.DnsProbes | ForEach-Object { "  [$(if($_.Passed){'PASS'}else{'FAIL'})] $($_.Check) -> $($_.Details)" })
            }
        }
        'Scraper' {
            @($State.Scraper | ForEach-Object {
                "[{0,-6}] [{1,-21}] {2} | {3}" -f $_.Severity, $_.Category, $_.Name, $_.Path
            })
        }
        'Activity Log' {
            if ($State.MonitorActivity.Count) {
                @($State.MonitorActivity | ForEach-Object {
                    "$($_.Time) [$($_.Severity.PadRight(4))] $($_.Category): $($_.Summary)"
                })
            } else {
                @('No live monitor changes detected yet.')
            }
        }
        'Installs & Backups' {
            @('--- Available Backups (Newest First) ---') +
            @($State.Backups | ForEach-Object { "  [$($_.Kind.PadRight(8))] $($_.Name) | $($_.Path)" }) +
            @('', '--- Competition Tools ---') +
            @($State.Tools | ForEach-Object { "  [$(if($_.Installed){'OK     '}else{'MISSING'})] $($_.Tool.PadRight(32)) ($($_.Method))" }) +
            @('', '--- Fallback Scripts (shed-scripts) ---') +
            @($State.Fallbacks | ForEach-Object { "  $($_.Name.PadRight(20)) : $(if ($_.Exists) { "READY ($($_.Bytes) bytes)" } else { 'MISSING' })" })
        }
    }
}

function Start-PaladwinConsoleFallback {
    param($SessionContext, $InitialState, $MonitorState)
    $sections = @('Overview', 'Live Monitor', 'Overview & Net', 'Firewall View', 'Hardening & AuditPol', 'DNS', 'Scraper', 'Activity Log', 'Installs & Backups')
    $shortNav = @('1:Home', '2:Mon', '3:Net', '4:FW', '5:Hard', '6:DNS', '7:Scrape', '8:Log', '9:Bkup')
    $idx = 0
    $scroll = 0
    $statusNote = if ($script:GuiLoadError) { "Console UI ($($script:GuiLoadError))" } else { 'Console boxed dashboard ready.' }
    $state = $InitialState
    $dirty = $true
    $lastPollUi = [DateTimeOffset]::UtcNow

    while ($true) {
        if (([DateTimeOffset]::UtcNow - $lastPollUi).TotalMilliseconds -ge 1000) {
            Update-MonitorState -State $MonitorState
            $prevActCount = $state.MonitorActivity.Count
            Update-PaladwinStateMonitorOnly -State $state -MonitorState $MonitorState
            $lastPollUi = [DateTimeOffset]::UtcNow
            if ($idx -in @(0, 1, 7) -or $state.MonitorActivity.Count -ne $prevActCount) {
                $dirty = $true
            }
        }

        if ($dirty) {
            $dirty = $false
            $w = 104; $h = 30
            try {
                $w = [Math]::Max(80, [Math]::Min(160, [Console]::WindowWidth - 1))
                $h = [Math]::Max(24, [Console]::WindowHeight - 1)
                [Console]::BackgroundColor = [ConsoleColor]::Black
                [Console]::ForegroundColor = [ConsoleColor]::White
                Clear-Host
            } catch {}

            $hdr = " PALADWIN | $($state.HostProfile.HostName) ($($state.HostProfile.Profile)) | CIDR $($SessionContext.InternalCidr) | Updated $($state.CollectedUtc.Substring(11,8))Z "
            Write-Host (Format-BoxText $hdr $w) -ForegroundColor Cyan
            $navBar = for ($i = 0; $i -lt $shortNav.Count; $i++) {
                if ($i -eq $idx) { "[$($shortNav[$i])*]" } else { " $($shortNav[$i]) " }
            }
            Write-Host (Format-BoxText ($navBar -join ' ') $w) -ForegroundColor Yellow

            if ($idx -eq 0) {
                $colW = [Math]::Floor(($w - 2) / 2)
                $hp = $state.HostProfile
                $box1 = New-BoxLines 'Host & Network' @(
                    "Host  : $($hp.HostName) ($($hp.Profile))"
                    "IPv4  : $($hp.IPv4Addresses -join ', ')"
                    "GW    : $($hp.Gateways -join ', ')"
                    "DNS   : $($hp.DnsServers -join ', ')"
                    "Ports : $($hp.ListeningPorts.Count) listening | $($hp.ConnectionsCount) est."
                    "Hosts : $(if($state.HostsOverrides.Count){"$($state.HostsOverrides.Count) overrides"}else{'Clean'})"
                ) $colW 6
                $svcLines = @($state.Services | Select-Object -First 6 | ForEach-Object { "$($_.Name.PadRight(13)) $($_.Status) ($($_.StartType))" })
                $box2 = New-BoxLines 'Services' $svcLines $colW 6

                $fv = $state.FirewallView
                $apOk = @($state.AuditPolicy | Where-Object Compliant).Count
                $box3 = New-BoxLines 'Firewall & AuditPol' @(
                    "Profiles : $(@($fv.Profiles | Where-Object Enabled).Count)/$($fv.Profiles.Count) Enabled"
                    "Conflicts: $($fv.ScopeConflicts.Count) scope | $($fv.ScoredBlocks.Count) scored blk"
                    "Legacy   : $($fv.EditableLegacy.Count) editable local"
                    "AuditPol : $apOk/$($state.AuditPolicy.Count) compliant"
                    "WinRM    : $($state.WinRm.ServiceStatus) / CBT $($state.WinRm.CbtHardeningLevel)"
                    "Backups  : $($state.Backups.Count) saved"
                ) $colW 6

                $dnsLines = if ($state.Dns) {
                    @("Zones   : $($state.Dns.Zones.Count) | Fwd: $($state.Dns.Forwarders -join ', ')") +
                    @($state.DnsProbes | Select-Object -First 4 | ForEach-Object { "[$(if($_.Passed){'OK'}else{'FL'})] $($_.Check)" }) +
                    @("Scraper : $($state.Scraper.Count) findings | Tools: $(@($state.Tools | Where-Object Installed).Count)/$($state.Tools.Count)")
                } else {
                    @('DNS role: Not installed on this host', "Scraper : $($state.Scraper.Count) findings", "Tools   : $(@($state.Tools | Where-Object Installed).Count)/$($state.Tools.Count)")
                }
                $box4 = New-BoxLines 'DNS, Scraper & Tools' $dnsLines $colW 6

                $actH = [Math]::Max(4, $h - 21)
                $actLines = if ($state.MonitorActivity.Count) {
                    @($state.MonitorActivity | Select-Object -First $actH | ForEach-Object { "$($_.Time) [$($_.Severity)] $($_.Category): $($_.Summary)" })
                } else {
                    @('Monitoring active (bounded RunspacePool max=2). Waiting for changes...')
                }
                $boxAct = New-BoxLines 'Live Activity & Alerts' $actLines $w $actH

                foreach ($line in (Merge-BoxColumns $box1 $box2)) { Write-Host $line }
                foreach ($line in (Merge-BoxColumns $box3 $box4)) { Write-Host $line }
                foreach ($line in $boxAct) { Write-Host $line }
            } else {
                $allLines = @(Get-SectionLines -State $state -Section $sections[$idx])
                $bodyH = [Math]::Max(8, $h - 7)
                $maxScroll = [Math]::Max(0, $allLines.Count - $bodyH)
                if ($scroll -gt $maxScroll) { $scroll = $maxScroll }
                $slice = @($allLines | Select-Object -Skip $scroll -First $bodyH)
                $title = "$($sections[$idx]) ($($scroll+1)-$([Math]::Min($allLines.Count, $scroll+$bodyH))/$($allLines.Count))"
                foreach ($line in (New-BoxLines $title $slice $w $bodyH)) { Write-Host $line }
            }

            Write-Host (Format-BoxText "Status: $statusNote" $w) -ForegroundColor Green
            Write-Host (Format-BoxText 'Keys: [1-9]/Tab View | [j/k/Arrows] Scroll | [R] Full Refresh | [A] Fix AuditPol | [D] DNS Backup | [F] Restore FW | [Z] Restore DNS | [E] Export | [Q] Quit' $w) -ForegroundColor Cyan
        }

        if (-not [Console]::KeyAvailable) {
            Start-Sleep -Milliseconds 100
            continue
        }

        $key = [Console]::ReadKey($true)
        $statusNote = ''
        $dirty = $true
        if ($key.Key -eq [ConsoleKey]::Tab) { $idx = ($idx + 1) % $sections.Count; $scroll = 0; continue }
        if ($key.Key -eq [ConsoleKey]::RightArrow) { $idx = ($idx + 1) % $sections.Count; $scroll = 0; continue }
        if ($key.Key -eq [ConsoleKey]::LeftArrow) { $idx = ($idx - 1 + $sections.Count) % $sections.Count; $scroll = 0; continue }
        if ($key.Key -eq [ConsoleKey]::DownArrow -or $key.KeyChar -eq 'j') { $scroll += 1; continue }
        if ($key.Key -eq [ConsoleKey]::UpArrow -or $key.KeyChar -eq 'k') { $scroll = [Math]::Max(0, $scroll - 1); continue }
        if ($key.Key -eq [ConsoleKey]::PageDown) { $scroll += 10; continue }
        if ($key.Key -eq [ConsoleKey]::PageUp) { $scroll = [Math]::Max(0, $scroll - 10); continue }

        switch ($key.KeyChar) {
            '1' { $idx = 0; $scroll = 0 }
            '2' { $idx = 1; $scroll = 0 }
            '3' { $idx = 2; $scroll = 0 }
            '4' { $idx = 3; $scroll = 0 }
            '5' { $idx = 4; $scroll = 0 }
            '6' { $idx = 5; $scroll = 0 }
            '7' { $idx = 6; $scroll = 0 }
            '8' { $idx = 7; $scroll = 0 }
            '9' { $idx = 8; $scroll = 0 }
            { $_ -in 'r', 'R' } {
                Write-Host 'Refreshing full host inventory...' -ForegroundColor Yellow
                Update-MonitorState -State $MonitorState
                $state = Get-PaladwinState -SessionContext $SessionContext -MonitorState $MonitorState
                $statusNote = 'Full inventory refreshed.'
            }
            { $_ -in 'f', 'F' } {
                $latestFw = $state.Backups | Where-Object Kind -EQ 'Firewall' | Select-Object -First 1
                if ($latestFw) {
                    try { $null = Restore-FirewallPolicyBackup -BackupPath $latestFw.Path -ActionsFile $script:Workspace.ActionsFile; $statusNote = "Firewall restored from $($latestFw.Name)" }
                    catch { $statusNote = "FW restore failed: $($_.Exception.Message)" }
                } else { $statusNote = 'No .wfw backup found.' }
            }
            { $_ -in 'd', 'D' } {
                try { $res = Backup-DnsConfiguration -BackupRoot $script:Workspace.BackupsDirectory; $statusNote = "DNS backup saved: $($res.Directory)" }
                catch { $statusNote = "DNS backup failed: $($_.Exception.Message)" }
            }
            { $_ -in 'z', 'Z' } {
                $latestDns = $state.Backups | Where-Object Kind -EQ 'DNS' | Select-Object -First 1
                if ($latestDns) {
                    try {
                        $prev = Restore-DnsFromBackup -BackupDirectory $latestDns.Path
                        if ((Read-Host "Restore $($prev.PlannedActions.Count) DNS item(s) from $($latestDns.Name)? Type RESTORE DNS") -ceq 'RESTORE DNS') {
                            $r = Restore-DnsFromBackup -BackupDirectory $latestDns.Path -Apply -ActionsFile $script:Workspace.ActionsFile
                            $statusNote = "Restored $($r.RestoredCount) DNS items."
                        }
                    } catch { $statusNote = "DNS restore failed: $($_.Exception.Message)" }
                } else { $statusNote = 'No DNS backup found.' }
            }
            { $_ -in 'a', 'A' } {
                try { $null = Set-AuditPolicyBaseline -ActionsFile $script:Workspace.ActionsFile; $state.AuditPolicy = @(Get-AuditPolicyStatus); $statusNote = 'AuditPol and PS logging applied.' }
                catch { $statusNote = "AuditPol failed: $($_.Exception.Message)" }
            }
            { $_ -in 'e', 'E' } {
                try { $p = Export-PaladwinSnapshot -State $state; $statusNote = "Snapshot exported: $p" }
                catch { $statusNote = "Export failed: $($_.Exception.Message)" }
            }
            { $_ -in 'q', 'Q' } { return }
        }
    }
}

function Start-PaladwinTui {
    param($SessionContext, $InitialState, $MonitorState)
    $app = [Terminal.Gui.App.Application]::Create()
    $app.Init()
    try {
        $sections = @('Overview', 'Live Monitor', 'Overview & Net', 'Firewall View', 'Hardening & AuditPol', 'DNS', 'Scraper', 'Activity Log', 'Installs & Backups')
        $script:CurrentState = $InitialState

        $window = [Terminal.Gui.Views.Window]::new()
        $window.Title = "PALADWIN | $($script:CurrentState.HostProfile.HostName) ($($SessionContext.Profile) | $($SessionContext.InternalCidr))"
        $window.X = 0; $window.Y = 0
        $window.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $window.Height = [Terminal.Gui.ViewBase.Dim]::Fill()

        $navFrame = [Terminal.Gui.Views.FrameView]::new()
        $navFrame.Title = 'Views'
        $navFrame.X = 0; $navFrame.Y = 0; $navFrame.Width = 24
        $navFrame.Height = [Terminal.Gui.ViewBase.Dim]::Fill(3)

        $navList = [Terminal.Gui.Views.ListView]::new()
        $navList.X = 0; $navList.Y = 0
        $navList.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $navList.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $navList.Source = [Terminal.Gui.Views.ListWrapper[string]]::new([string[]]$sections)
        $null = $navFrame.Add($navList)

        # Itemized boxed detail panel
        $hostBox = [Terminal.Gui.Views.FrameView]::new()
        $hostBox.Title = 'Host / Summary'
        $hostBox.X = 24; $hostBox.Y = 0
        $hostBox.Width = [Terminal.Gui.ViewBase.Dim]::Percent(50)
        $hostBox.Height = 9
        $hostText = [Terminal.Gui.Views.TextView]::new()
        $hostText.ReadOnly = $true; $hostText.X = 0; $hostText.Y = 0
        $hostText.Width = [Terminal.Gui.ViewBase.Dim]::Fill(); $hostText.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $null = $hostBox.Add($hostText)

        $healthBox = [Terminal.Gui.Views.FrameView]::new()
        $healthBox.Title = 'Status / Counts'
        $healthBox.X = [Terminal.Gui.ViewBase.Pos]::Right($hostBox); $healthBox.Y = 0
        $healthBox.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $healthBox.Height = 9
        $healthText = [Terminal.Gui.Views.TextView]::new()
        $healthText.ReadOnly = $true; $healthText.X = 0; $healthText.Y = 0
        $healthText.Width = [Terminal.Gui.ViewBase.Dim]::Fill(); $healthText.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $null = $healthBox.Add($healthText)

        $listBox = [Terminal.Gui.Views.FrameView]::new()
        $listBox.Title = 'Items'
        $listBox.X = 24; $listBox.Y = 9
        $listBox.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $listBox.Height = [Terminal.Gui.ViewBase.Dim]::Fill(3)

        $itemList = [Terminal.Gui.Views.ListView]::new()
        $itemList.X = 0; $itemList.Y = 0
        $itemList.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $itemList.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $null = $listBox.Add($itemList)

        $statusLabel = [Terminal.Gui.Views.Label]::new()
        $statusLabel.X = 0; $statusLabel.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(2)
        $statusLabel.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $statusLabel.Text = "Ready | Workspace: $($script:Workspace.BaseDirectory)"

        $btnRefresh = [Terminal.Gui.Views.Button]::new(); $btnRefresh.Text = 'Full Refresh'; $btnRefresh.X = 0; $btnRefresh.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnAudit = [Terminal.Gui.Views.Button]::new(); $btnAudit.Text = 'Fix AuditPol'; $btnAudit.X = 18; $btnAudit.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnDnsBackup = [Terminal.Gui.Views.Button]::new(); $btnDnsBackup.Text = 'Backup DNS'; $btnDnsBackup.X = 36; $btnDnsBackup.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnExport = [Terminal.Gui.Views.Button]::new(); $btnExport.Text = 'Export'; $btnExport.X = 52; $btnExport.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnQuit = [Terminal.Gui.Views.Button]::new(); $btnQuit.Text = 'Quit'; $btnQuit.X = 64; $btnQuit.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)

        $renderView = {
            $s = $script:CurrentState
            $hp = $s.HostProfile
            $hostText.Text = @(
                "Host : $($hp.HostName) ($($hp.Profile))"
                "CIDR : $($s.SessionContext.InternalCidr)"
                "IPv4 : $($hp.IPv4Addresses -join ', ')"
                "GW   : $($hp.Gateways -join ', ')"
                "DNS  : $($hp.DnsServers -join ', ')"
            ) -join "`n"

            $apOk = @($s.AuditPolicy | Where-Object Compliant).Count
            $healthText.Text = @(
                "Firewall : $($s.FirewallView.ScopeConflicts.Count) conflicts / $($s.FirewallView.ScoredBlocks.Count) blk"
                "AuditPol : $apOk/$($s.AuditPolicy.Count) compliant"
                "Services : $($s.Services.Count) tracked"
                "Scraper  : $($s.Scraper.Count) findings"
                "Activity : $($s.MonitorActivity.Count) changes"
            ) -join "`n"

            $i = [Math]::Max(0, [Math]::Min($sections.Count - 1, $navList.SelectedItem))
            $sec = $sections[$i]
            $listBox.Title = $sec
            $lines = @(Get-SectionLines -State $s -Section $sec | ForEach-Object { ConvertTo-PaladwinSafeText $_ -SingleLine })
            if (-not $lines.Count) { $lines = @('(empty)') }
            $itemList.Source = [Terminal.Gui.Views.ListWrapper[string]]::new([string[]]$lines)
        }

        $navList.Add_SelectedItemChanged({ & $renderView })
        $btnRefresh.Add_Accepted({
            $statusLabel.Text = 'Refreshing full inventory...'
            Update-MonitorState -State $MonitorState
            $script:CurrentState = Get-PaladwinState -SessionContext $SessionContext -MonitorState $MonitorState
            & $renderView
            $statusLabel.Text = "Refreshed at $($script:CurrentState.CollectedUtc)"
        })
        $btnAudit.Add_Accepted({
            try {
                $null = Set-AuditPolicyBaseline -ActionsFile $script:Workspace.ActionsFile
                $script:CurrentState.AuditPolicy = @(Get-AuditPolicyStatus)
                & $renderView
                $statusLabel.Text = 'AuditPol and PowerShell logging enabled.'
            } catch { $statusLabel.Text = "AuditPol failed: $($_.Exception.Message)" }
        })
        $btnDnsBackup.Add_Accepted({
            try {
                $res = Backup-DnsConfiguration -BackupRoot $script:Workspace.BackupsDirectory
                $script:CurrentState.Backups = @(Get-PaladwinBackups -BackupsDirectory $script:Workspace.BackupsDirectory)
                $statusLabel.Text = "DNS backup saved: $($res.Directory)"
            } catch { $statusLabel.Text = "DNS backup failed: $($_.Exception.Message)" }
        })
        $btnExport.Add_Accepted({
            try {
                $p = Export-PaladwinSnapshot -State $script:CurrentState
                $statusLabel.Text = "Snapshot saved: $p"
            } catch { $statusLabel.Text = "Export failed: $($_.Exception.Message)" }
        })
        $btnQuit.Add_Accepted({ $app.RequestStop() })

        & $renderView
        $null = $window.Add($navFrame, $hostBox, $healthBox, $listBox, $statusLabel, $btnRefresh, $btnAudit, $btnDnsBackup, $btnExport, $btnQuit)
        $app.Run($window)
    } finally {
        $app.Dispose()
    }
}

$hostProfile = Get-PaladwinHostProfile
$session = Read-PaladwinSessionContext -HostProfile $hostProfile -PresetCidr $InternalCidr -PresetDomain $DomainName -PresetSqlPorts $SqlTcpPorts -PresetSqlBrowser ([bool]$SqlBrowser) -PresetWebUrl $WebProbeUrl

$mon = New-MonitorState -Profile $session.Profile -Domain $session.DomainName -WebTarget $session.WebProbeUrl
try {
    Write-Host "`nCollecting initial host inventory (tab switching will be instant afterwards)..." -ForegroundColor Cyan
    Update-MonitorState -State $mon
    $initialState = Get-PaladwinState -SessionContext $session -MonitorState $mon -ShowProgress

    if ($Snapshot) {
        $deadline = [DateTimeOffset]::UtcNow.AddSeconds(10)
        while ((@($mon.Jobs | Where-Object { -not $_.LastSuccess }).Count -gt 0) -and ([DateTimeOffset]::UtcNow -lt $deadline)) {
            Start-Sleep -Milliseconds 50
            Update-MonitorState -State $mon
        }
        Update-PaladwinStateMonitorOnly -State $initialState -MonitorState $mon
        $out = Export-PaladwinSnapshot -State $initialState -OutDirectory $SnapshotDirectory
        Write-Output $out
        return
    }

    if (-not $ConsoleFallback -and (Resolve-PaladwinGui -ExplicitPath $DependencyPath)) {
        Start-PaladwinTui -SessionContext $session -InitialState $initialState -MonitorState $mon
    } else {
        Start-PaladwinConsoleFallback -SessionContext $session -InitialState $initialState -MonitorState $mon
    }
} finally {
    Stop-MonitorState -State $mon
}
