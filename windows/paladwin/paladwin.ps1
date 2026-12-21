#Requires -Version 7.6

<#
.SYNOPSIS
Paladwin: unified PowerShell 7 dashboard and workflow console for AD-DNS and MSSQL servers.
.DESCRIPTION
Imports all Shed.* modules under .\modules, gathers a shared startup session
context (role verification + internal CIDR + optional role parameters), and
launches the Terminal.Gui v2 TUI (via PSTui) or the built-in keyboard console
fallback.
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
    param($SessionContext, $MonitorState)
    $hp = Get-PaladwinHostProfile
    $fwSummary = Get-FirewallQuickSummary
    $fwVis = Get-FirewallRuleVisualization -SessionContext $SessionContext
    $winrm = Get-WinRmConfiguration
    $services = @(Get-ServiceHardeningInventory)
    $auditPol = @(Get-AuditPolicyStatus)
    $hostsOverrides = @(Get-HostsFileOverrides)
    $dns = if ($hp.Profile -eq 'AD-DNS' -or $hp.HasDnsRole) { Get-DnsStatusSummary } else { $null }
    $dnsProbes = if ($SessionContext.DomainName) { @(Invoke-DnsQuickProbes -DomainName $SessionContext.DomainName) } else { @() }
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

function Export-PaladwinSnapshot {
    param([object]$State, [string]$OutDirectory)
    $dir = if ($OutDirectory) { Initialize-PaladwinDirectory $OutDirectory -Private } else { $script:Workspace.LogsDirectory }
    $path = Join-Path $dir ("paladwin-snapshot-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
    $State | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop
    return $path
}

function Resolve-PaladwinGui {
    param([string]$ExplicitPath)
    $candidates = @()
    if ($ExplicitPath) { $candidates += $ExplicitPath }
    $localDep = Join-Path $script:PaladwinRoot 'deps\PSTui\1.0.0\PSTui.psd1'
    if (Test-Path -LiteralPath $localDep -PathType Leaf) { $candidates += $localDep }
    $installed = Get-Module -ListAvailable PSTui -ErrorAction SilentlyContinue | Sort-Object Version -Descending | Select-Object -First 1
    if ($installed) { $candidates += $installed.Path }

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
        } catch {}
    }
    return $false
}

function Get-SectionLines {
    param([object]$State, [string]$Section)
    switch ($Section) {
        'Live Monitor' {
            $lines = @('--- Live Collectors & Listening/Active Connections ---')
            $lines += @($State.MonitorRows | ForEach-Object { "  [$($_.Status)] [$($_.Section)] $($_.Name) : $($_.Summary)" })
            $lines += @('', '--- Recent Detected Changes ---')
            if ($State.MonitorActivity.Count) {
                $lines += @($State.MonitorActivity | Select-Object -First 25 | ForEach-Object { "  $($_.Time) [$($_.Severity)] $($_.Category): $($_.Summary)" })
            } else {
                $lines += '  No baseline changes detected yet.'
            }
            $lines
        }
        'Overview & Net' {
            $hp = $State.HostProfile
            @(
                "Host       : $($hp.HostName) (Role: $($hp.Profile))"
                "CIDR       : $($State.SessionContext.InternalCidr) (Reverse: $($State.SessionContext.Network.ReverseZone))"
                "Domain     : $($State.SessionContext.DomainName)"
                "OS         : $($hp.OS)"
                "PowerShell : $($hp.PSVersion) | Elevated: $($hp.IsElevated)"
                "IPv4       : $($hp.IPv4Addresses -join ', ')"
                "Gateway    : $($hp.Gateways -join ', ')"
                "DNS Client : $($hp.DnsServers -join ', ')"
                "Hosts File : $(if ($State.HostsOverrides.Count) { "$($State.HostsOverrides.Count) active entry(ies)" } else { 'Clean' })"
                ''
                '--- Listening TCP Ports ---'
            ) + @($hp.ListeningPorts | ForEach-Object { "  $($_.LocalAddress):$($_.LocalPort)  ($($_.Process))" }) + @(
                ''
                "--- Active Non-Loopback Connections ($($hp.ConnectionsCount)) ---"
            ) + @($hp.ActiveConnections | Select-Object -First 30 | ForEach-Object { "  :$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort) ($($_.Process))" })
        }
        'Firewall View' {
            $fv = $State.FirewallView
            @(
                '--- Profiles ---'
            ) + @($fv.Profiles | ForEach-Object { "  $($_.Name): Enabled=$($_.Enabled) In=$($_.DefaultInbound) Out=$($_.DefaultOutbound)" }) + @(
                "Scope Conflicts : $($fv.ScopeConflicts.Count) | Scored Blocks: $($fv.ScoredBlocks.Count) | Editable Legacy: $($fv.EditableLegacy.Count)"
                ''
                '--- Active Rules (Store | Dir | Action | Category | Ports | Sources | Flag) ---'
            ) + @($fv.Rows | Select-Object -First 80 | ForEach-Object {
                $flagText = if ($_.Flag) { " [$($_.Flag)]" } else { '' }
                "  $($_.Store) | $($_.Direction) | $($_.Action) | $($_.Category) | $($_.DisplayName) | Port=$($_.LocalPort) | Src=$($_.RemoteAddress)$flagText"
            })
        }
        'Hardening & AuditPol' {
            $w = $State.WinRm
            @(
                '--- Services ---'
            ) + @($State.Services | ForEach-Object { "  [$($_.Group)] $($_.Name) : $($_.Status) ($($_.StartType))" }) + @(
                ''
                "WinRM: $($w.ServiceStatus) ($($w.ServiceStartType)) | Unenc=$($w.AllowUnencrypted) | Basic=$($w.ServiceBasicAuth) | CBT=$($w.CbtHardeningLevel)"
                ''
                '--- Audit Policy Subcategories ---'
            ) + @($State.AuditPolicy | ForEach-Object {
                $mark = if ($_.Compliant) { 'OK' } else { 'GAP' }
                "  [$mark] $($_.Subcategory) : $($_.Setting)"
            })
        }
        'DNS' {
            if (-not $State.Dns) {
                @('DNS role is not installed on this host.')
            } else {
                $d = $State.Dns
                @('--- DNS Services ---') +
                @($d.Services | ForEach-Object { "  $($_.Name) : $($_.Status) ($($_.StartType))" }) +
                @('', '--- Zones ---') +
                @($d.Zones | ForEach-Object { "  $($_.ZoneName) | $($_.ZoneType) | DS=$($_.IsDsIntegrated) | Update=$($_.DynamicUpdate) | Paused=$($_.IsPaused)" }) +
                @('', "Forwarders : $($d.Forwarders -join ', ')", '', '--- Probes ---') +
                @($State.DnsProbes | ForEach-Object { "  [$(if($_.Passed){'PASS'}else{'FAIL'})] $($_.Check) -> $($_.Details)" })
            }
        }
        'Scraper' {
            @($State.Scraper | ForEach-Object { "[$($_.Severity)] [$($_.Category)] $($_.Name) | $($_.Path) | $($_.Details)" })
        }
        'Installs & Backups' {
            @('--- Available Backups (Newest First) ---') +
            @($State.Backups | Select-Object -First 15 | ForEach-Object { "  [$($_.Kind)] $($_.Name) | $($_.Path)" }) +
            @('', '--- Competition Tools ---') +
            @($State.Tools | ForEach-Object { "  [$(if($_.Installed){'INSTALLED'}else{'MISSING'})] $($_.Tool) ($($_.Method)) - $($_.Details)" }) +
            @('', '--- Fallback Scripts (shed-scripts) ---') +
            @($State.Fallbacks | ForEach-Object { "  $($_.Name) : $(if ($_.Exists) { "READY ($($_.Bytes) bytes)" } else { 'MISSING' })" })
        }
    }
}

function Start-PaladwinConsoleFallback {
    param($SessionContext)
    $mon = New-MonitorState -Profile $SessionContext.Profile -Domain $SessionContext.DomainName -WebTarget $SessionContext.WebProbeUrl
    try {
        Update-MonitorState -State $mon
        Start-Sleep -Milliseconds 400
        Update-MonitorState -State $mon

        $sections = @('Live Monitor', 'Overview & Net', 'Firewall View', 'Hardening & AuditPol', 'DNS', 'Scraper', 'Installs & Backups')
        $idx = 0
        $statusNote = ''

        while ($true) {
            Update-MonitorState -State $mon
            $state = Get-PaladwinState -SessionContext $SessionContext -MonitorState $mon
            try {
                [Console]::BackgroundColor = [ConsoleColor]::Black
                [Console]::ForegroundColor = [ConsoleColor]::White
                Clear-Host
            } catch {}

            $sec = $sections[$idx]
            Write-Host "=== PALADWIN | $($state.HostProfile.HostName) ($($state.HostProfile.Profile)) | CIDR: $($SessionContext.InternalCidr) | Updated: $($state.CollectedUtc) ===" -ForegroundColor Cyan
            $nav = for ($i = 0; $i -lt $sections.Count; $i++) {
                if ($i -eq $idx) { "[$($i+1):*$($sections[$i])*]" } else { "[$($i+1):$($sections[$i])]" }
            }
            Write-Host ($nav -join ' ') -ForegroundColor Yellow
            Write-Host ('-' * 105) -ForegroundColor DarkGray
            foreach ($line in @(Get-SectionLines -State $state -Section $sec)) { Write-Host $line }
            Write-Host ('-' * 105) -ForegroundColor DarkGray
            if ($statusNote) { Write-Host "Status: $statusNote" -ForegroundColor Green }
            Write-Host 'Keys: [1-7] View | [R] Refresh | [F] Restore Firewall (.wfw) | [D] Backup DNS | [Z] Restore DNS | [A] Fix AuditPol | [E] Export | [Q] Quit' -ForegroundColor Cyan

            $key = [Console]::ReadKey($true)
            $statusNote = ''
            switch ($key.KeyChar) {
                '1' { $idx = 0 }
                '2' { $idx = 1 }
                '3' { $idx = 2 }
                '4' { $idx = 3 }
                '5' { $idx = 4 }
                '6' { $idx = 5 }
                '7' { $idx = 6 }
                'r' { Update-MonitorState -State $mon; $statusNote = 'Polled collectors.' }
                'R' { Update-MonitorState -State $mon; $statusNote = 'Polled collectors.' }
                'f' {
                    $latestFw = $state.Backups | Where-Object Kind -EQ 'Firewall' | Select-Object -First 1
                    if ($latestFw) { $null = Restore-FirewallPolicyBackup -BackupPath $latestFw.Path -ActionsFile $script:Workspace.ActionsFile; $statusNote = "Firewall restored from $($latestFw.Name)" }
                    else { $statusNote = 'No .wfw backup found.' }
                }
                'F' {
                    $latestFw = $state.Backups | Where-Object Kind -EQ 'Firewall' | Select-Object -First 1
                    if ($latestFw) { $null = Restore-FirewallPolicyBackup -BackupPath $latestFw.Path -ActionsFile $script:Workspace.ActionsFile; $statusNote = "Firewall restored from $($latestFw.Name)" }
                    else { $statusNote = 'No .wfw backup found.' }
                }
                'd' { $res = Backup-DnsConfiguration -BackupRoot $script:Workspace.BackupsDirectory; $statusNote = "DNS backup saved: $($res.Directory)" }
                'D' { $res = Backup-DnsConfiguration -BackupRoot $script:Workspace.BackupsDirectory; $statusNote = "DNS backup saved: $($res.Directory)" }
                'z' {
                    $latestDns = $state.Backups | Where-Object Kind -EQ 'DNS' | Select-Object -First 1
                    if ($latestDns) {
                        $prev = Restore-DnsFromBackup -BackupDirectory $latestDns.Path
                        if ((Read-Host "Restore $($prev.PlannedActions.Count) DNS item(s) from $($latestDns.Name)? Type RESTORE DNS") -ceq 'RESTORE DNS') {
                            $r = Restore-DnsFromBackup -BackupDirectory $latestDns.Path -Apply -ActionsFile $script:Workspace.ActionsFile
                            $statusNote = "Restored $($r.RestoredCount) DNS items."
                        }
                    } else { $statusNote = 'No DNS backup found.' }
                }
                'Z' {
                    $latestDns = $state.Backups | Where-Object Kind -EQ 'DNS' | Select-Object -First 1
                    if ($latestDns) {
                        $prev = Restore-DnsFromBackup -BackupDirectory $latestDns.Path
                        if ((Read-Host "Restore $($prev.PlannedActions.Count) DNS item(s) from $($latestDns.Name)? Type RESTORE DNS") -ceq 'RESTORE DNS') {
                            $r = Restore-DnsFromBackup -BackupDirectory $latestDns.Path -Apply -ActionsFile $script:Workspace.ActionsFile
                            $statusNote = "Restored $($r.RestoredCount) DNS items."
                        }
                    } else { $statusNote = 'No DNS backup found.' }
                }
                'a' { $null = Set-AuditPolicyBaseline -ActionsFile $script:Workspace.ActionsFile; $statusNote = 'Audit policy and PS logging baseline applied.' }
                'A' { $null = Set-AuditPolicyBaseline -ActionsFile $script:Workspace.ActionsFile; $statusNote = 'Audit policy and PS logging baseline applied.' }
                'e' { $p = Export-PaladwinSnapshot -State $state; $statusNote = "Snapshot exported: $p" }
                'E' { $p = Export-PaladwinSnapshot -State $state; $statusNote = "Snapshot exported: $p" }
                'q' { return }
                'Q' { return }
            }
        }
    } finally {
        Stop-MonitorState -State $mon
    }
}

function Start-PaladwinTui {
    param($SessionContext)
    $mon = New-MonitorState -Profile $SessionContext.Profile -Domain $SessionContext.DomainName -WebTarget $SessionContext.WebProbeUrl
    Update-MonitorState -State $mon
    $app = [Terminal.Gui.App.Application]::Create()
    $app.Init()
    try {
        $sections = @('Live Monitor', 'Overview & Net', 'Firewall View', 'Hardening & AuditPol', 'DNS', 'Scraper', 'Installs & Backups')
        $script:CurrentState = Get-PaladwinState -SessionContext $SessionContext -MonitorState $mon

        $window = [Terminal.Gui.Views.Window]::new()
        $window.Title = "PALADWIN - $($script:CurrentState.HostProfile.HostName) ($($SessionContext.Profile) | $($SessionContext.InternalCidr))"
        $window.X = 0; $window.Y = 0
        $window.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $window.Height = [Terminal.Gui.ViewBase.Dim]::Fill()

        $navList = [Terminal.Gui.Views.ListView]::new()
        $navList.Title = 'Views'
        $navList.X = 0; $navList.Y = 0; $navList.Width = 24
        $navList.Height = [Terminal.Gui.ViewBase.Dim]::Fill(3)
        $navList.Source = [Terminal.Gui.Views.ListWrapper[string]]::new([string[]]$sections)

        $detailView = [Terminal.Gui.Views.TextView]::new()
        $detailView.Title = 'Details'
        $detailView.ReadOnly = $true
        $detailView.X = 25; $detailView.Y = 0
        $detailView.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $detailView.Height = [Terminal.Gui.ViewBase.Dim]::Fill(3)

        $statusLabel = [Terminal.Gui.Views.Label]::new()
        $statusLabel.X = 0; $statusLabel.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(2)
        $statusLabel.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $statusLabel.Text = "Ready | Workspace: $($script:Workspace.BaseDirectory)"

        $btnRefresh = [Terminal.Gui.Views.Button]::new(); $btnRefresh.Text = 'Refresh'; $btnRefresh.X = 0; $btnRefresh.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnAudit = [Terminal.Gui.Views.Button]::new(); $btnAudit.Text = 'Fix AuditPol'; $btnAudit.X = 13; $btnAudit.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnDnsBackup = [Terminal.Gui.Views.Button]::new(); $btnDnsBackup.Text = 'Backup DNS'; $btnDnsBackup.X = 31; $btnDnsBackup.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnExport = [Terminal.Gui.Views.Button]::new(); $btnExport.Text = 'Export'; $btnExport.X = 47; $btnExport.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnQuit = [Terminal.Gui.Views.Button]::new(); $btnQuit.Text = 'Quit'; $btnQuit.X = 59; $btnQuit.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)

        $renderSection = {
            $i = [Math]::Max(0, [Math]::Min($sections.Count - 1, $navList.SelectedItem))
            $sec = $sections[$i]
            $detailView.Title = $sec
            $detailView.Text = (Get-SectionLines -State $script:CurrentState -Section $sec) -join "`n"
        }

        $navList.Add_SelectedItemChanged({ & $renderSection })
        $btnRefresh.Add_Accepted({
            Update-MonitorState -State $mon
            $script:CurrentState = Get-PaladwinState -SessionContext $SessionContext -MonitorState $mon
            & $renderSection
            $statusLabel.Text = "Refreshed at $($script:CurrentState.CollectedUtc)"
        })
        $btnAudit.Add_Accepted({
            try {
                $null = Set-AuditPolicyBaseline -ActionsFile $script:Workspace.ActionsFile
                $script:CurrentState = Get-PaladwinState -SessionContext $SessionContext -MonitorState $mon
                & $renderSection
                $statusLabel.Text = 'Audit policy and PowerShell logging enabled.'
            } catch { $statusLabel.Text = "AuditPol failed: $($_.Exception.Message)" }
        })
        $btnDnsBackup.Add_Accepted({
            try {
                $res = Backup-DnsConfiguration -BackupRoot $script:Workspace.BackupsDirectory
                $statusLabel.Text = "DNS backup: $($res.Directory)"
            } catch { $statusLabel.Text = "DNS backup failed: $($_.Exception.Message)" }
        })
        $btnExport.Add_Accepted({
            try {
                $p = Export-PaladwinSnapshot -State $script:CurrentState
                $statusLabel.Text = "Snapshot saved: $p"
            } catch { $statusLabel.Text = "Export failed: $($_.Exception.Message)" }
        })
        $btnQuit.Add_Accepted({ $app.RequestStop() })

        & $renderSection
        $null = $window.Add($navList, $detailView, $statusLabel, $btnRefresh, $btnAudit, $btnDnsBackup, $btnExport, $btnQuit)
        $app.Run($window)
    } finally {
        $app.Dispose()
        Stop-MonitorState -State $mon
    }
}

$hostProfile = Get-PaladwinHostProfile
$session = Read-PaladwinSessionContext -HostProfile $hostProfile -PresetCidr $InternalCidr -PresetDomain $DomainName -PresetSqlPorts $SqlTcpPorts -PresetSqlBrowser ([bool]$SqlBrowser) -PresetWebUrl $WebProbeUrl

if ($Snapshot) {
    $mon = New-MonitorState -Profile $session.Profile -Domain $session.DomainName -WebTarget $session.WebProbeUrl
    try {
        Update-MonitorState -State $mon
        $deadline = [DateTimeOffset]::UtcNow.AddSeconds(10)
        while ((@($mon.Jobs | Where-Object { -not $_.LastSuccess }).Count -gt 0) -and ([DateTimeOffset]::UtcNow -lt $deadline)) {
            Start-Sleep -Milliseconds 50
            Update-MonitorState -State $mon
        }
        $state = Get-PaladwinState -SessionContext $session -MonitorState $mon
        $out = Export-PaladwinSnapshot -State $state -OutDirectory $SnapshotDirectory
        Write-Output $out
    } finally {
        Stop-MonitorState -State $mon
    }
    return
}

if (-not $ConsoleFallback -and (Resolve-PaladwinGui -ExplicitPath $DependencyPath)) {
    Start-PaladwinTui -SessionContext $session
} else {
    Start-PaladwinConsoleFallback -SessionContext $session
}
