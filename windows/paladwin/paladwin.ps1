#Requires -Version 7.6

<#
.SYNOPSIS
Paladwin: unified PowerShell 7 dashboard and workflow console for AD-DNS servers.
.DESCRIPTION
Imports all Shed.* modules under .\modules, collects a shared startup session
context (role verification + internal CIDR + AD domain settings), and
launches either the Terminal.Gui v2 boxed dashboard (via PSTui) or the fast,
non-blocking Unicode-boxed console dashboard.

Sections (in order):
  1. Home              - 2x2 summary dashboard + Live Activity box
  2. AD                - AD DS, AD CS, krbtgt status, and AD backups
  3. DNS               - Zones/records, AD locator probes, DNS logging, and DNS backups
  4. WinRM             - WinRM config, listeners, status, firewall rules, and backups
  5. Accounts & Groups - AD users, privileged groups, and cleanup preview
  6. Hardening         - Service hardening, Defender status/exclusions, and security policy
  7. Scraper           - Run scraping tests and review persistence findings
  8. Tools             - Tool install status, interactive installs, and fallback scripts
  9. Firewall          - Profiles, scope/block conflicts, rule table, and .wfw backups
 10. Net & Queries     - Network config, ports/connections, AD/DNS query & event monitoring
 11. Logs & Audit      - AuditPol compliance, DNS/Event log state, and Activity Log
 12. Backups & Actions - Unified backups across AD/DNS/WinRM/FW + recent action log
#>
[CmdletBinding()]
param(
    [switch]$Reconfigure,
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

function Get-SuggestedInternalCidr {
    param([string[]]$IPv4Addresses)
    foreach ($entry in @($IPv4Addresses)) {
        if (-not $entry -or $entry -notmatch '^([^/\s]+)/(\d{1,2})$') { continue }
        $ipText = $Matches[1]
        $prefix = [int]$Matches[2]
        $ip = $null
        if (-not [ipaddress]::TryParse($ipText, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork') { continue }
        if ($ipText -like '127.*' -or $ipText -like '169.254.*') { continue }
        if ($prefix -lt 8 -or $prefix -gt 32) { continue }
        $snappedPrefix = if ($prefix -ge 24) { 24 } elseif ($prefix -ge 16) { 16 } else { 8 }
        $octets = $ip.GetAddressBytes()
        $netIp = switch ($snappedPrefix) {
            24 { "$($octets[0]).$($octets[1]).$($octets[2]).0" }
            16 { "$($octets[0]).$($octets[1]).0.0" }
            8  { "$($octets[0]).0.0.0" }
        }
        return [PSCustomObject]@{
            Cidr     = "$netIp/$snappedPrefix"
            Source   = $entry
            Adjusted = ($prefix -ne $snappedPrefix)
        }
    }
    return $null
}

function Read-PaladwinSessionContext {
    param(
        [Parameter(Mandatory = $true)]$HostProfile,
        [string]$PresetCidr,
        [string]$PresetDomain,
        [string]$PresetWebUrl = '',
        [object]$SavedConfig,
        [switch]$SkipPrompts
    )
    $detected = Get-SuggestedInternalCidr -IPv4Addresses $HostProfile.IPv4Addresses
    $cidr = if ($PresetCidr) {
        $PresetCidr
    } elseif ($SavedConfig -and $SavedConfig.InternalCidr) {
        $SavedConfig.InternalCidr
    } elseif ($detected) {
        $detected.Cidr
    } else {
        ''
    }

    $suggestedDomain = if ($HostProfile.Domain) { $HostProfile.Domain.ToLowerInvariant() } else { '' }
    $domain = if ($PresetDomain) {
        $PresetDomain
    } elseif ($SavedConfig -and $SavedConfig.DomainName) {
        $SavedConfig.DomainName
    } else {
        $suggestedDomain
    }

    $web = if ($PresetWebUrl) {
        $PresetWebUrl
    } elseif ($SavedConfig -and $SavedConfig.WebProbeUrl) {
        $SavedConfig.WebProbeUrl
    } else {
        'https://one.one.one.one/'
    }

    $needsEdit = $false
    if (-not $SkipPrompts) {
        $cidrDisplay = if ($cidr) {
            if ($detected -and $detected.Adjusted -and -not $PresetCidr -and -not ($SavedConfig -and $SavedConfig.InternalCidr)) {
                "$cidr (adjusted from $($detected.Source))"
            } else {
                $cidr
            }
        } else {
            '(not detected)'
        }
        Write-Host "`n== Paladwin Startup Configuration (Auto-Detected) ==" -ForegroundColor Cyan
        Write-Host "  Host   : $($HostProfile.HostName) ($($HostProfile.Profile))"
        Write-Host "  IPv4   : $(if ($HostProfile.IPv4Addresses) { $HostProfile.IPv4Addresses -join ', ' } else { '(none)' })"
        Write-Host "  CIDR   : $cidrDisplay"
        Write-Host "  Domain : $(if ($domain) { $domain } else { '(not detected)' })"
        Write-Host "  Probe  : $(if ($web) { $web } else { '(none)' })"

        if ($cidr -and $domain) {
            $confirm = (Read-Host "`nDo these look correct? [Y/n] (Enter = Y)").Trim().ToUpperInvariant()
            $needsEdit = $confirm -in @('N', 'NO')
        } else {
            Write-Host "`nSome required values could not be auto-detected; please confirm below." -ForegroundColor Yellow
            $needsEdit = $true
        }
    }

    if ($needsEdit) {
        while ($true) {
            $cidrPrompt = if ($cidr) { "Internal IPv4 CIDR [/8, /16, /24] (Enter = $cidr)" } else { 'Internal IPv4 network in CIDR notation (/8, /16, /24, e.g. 172.20.240.0/24)' }
            $ans = (Read-Host $cidrPrompt).Trim()
            $candidate = if ($ans) { $ans } else { $cidr }
            try {
                $null = Resolve-PaladwinNetworkCidr $candidate
                $cidr = $candidate
                break
            } catch {
                Write-Host $_ -ForegroundColor Yellow
                $cidr = ''
            }
        }

        $domPrompt = if ($domain) { "AD DNS domain (Enter = $domain)" } else { 'AD DNS domain' }
        $domAns = (Read-Host $domPrompt).Trim()
        if ($domAns) { $domain = $domAns }

        $webPrompt = if ($web) { "Optional connectivity probe URL (Enter = $web, '-' clears)" } else { 'Optional connectivity probe URL (e.g. https://example.com; blank skips)' }
        $webAns = (Read-Host $webPrompt).Trim()
        if ($webAns -eq '-') { $web = '' } elseif ($webAns) { $web = $webAns }
    } else {
        # Ensure auto-detected/saved CIDR is still valid before proceeding.
        while ($true) {
            if (-not $cidr) {
                $cidr = (Read-Host 'Internal IPv4 network in CIDR notation (/8, /16, /24, e.g. 172.20.240.0/24)').Trim()
            }
            try {
                $null = Resolve-PaladwinNetworkCidr $cidr
                break
            } catch {
                Write-Host $_ -ForegroundColor Yellow
                $cidr = ''
            }
        }
    }

    New-PaladwinSessionContext -HostProfile $HostProfile -InternalCidr $cidr -DomainName $domain -WebProbeUrl $web
}

function Get-AdSectionSummary {
    param($HostProfile, [string]$LogsDirectory)
    if ($HostProfile.Profile -ne 'AD-DNS') {
        return [PSCustomObject]@{
            Available = $false
            Note      = "Host role is $($HostProfile.Profile) (AD DS / AD CS run on AD-DNS hosts)."
            Services  = @(Get-ServiceState 'Netlogon')
            AdcsWeb   = $false
            Krbtgt    = $null
            Error     = $null
        }
    }
    $svcNames = @('NTDS', 'Netlogon', 'Kdc', 'ADWS', 'W32Time', 'CertSvc')
    if ($HostProfile.AdcsWeb) { $svcNames += @('WAS', 'W3SVC') }
    $services = @($svcNames | ForEach-Object { Get-ServiceState $_ })
    $krbtgt = $null; $errText = $null
    try {
        $krbtgt = Get-KrbtgtRotationStatus -ReportDirectory $LogsDirectory
    } catch {
        $errText = $_.Exception.Message
    }
    [PSCustomObject]@{
        Available = $true
        Note      = "Domain: $($HostProfile.Domain) | AD CS Web Enrollment: $($HostProfile.AdcsWeb)"
        Services  = $services
        AdcsWeb   = [bool]$HostProfile.AdcsWeb
        Krbtgt    = $krbtgt
        Error     = $errText
    }
}

function Get-GroupPolicySummary {
    param([bool]$IsDomainController = $false)
    $gpos = @(); $links = @(); $errText = $null
    if (-not (Get-Command Get-GPO -ErrorAction SilentlyContinue)) {
        return [PSCustomObject]@{ Available = $false; Gpos = @(); Links = @(); Error = 'GroupPolicy module not available.' }
    }
    try {
        $gpos = @(Get-GPO -All -ErrorAction Stop | Sort-Object DisplayName | ForEach-Object {
            [PSCustomObject]@{
                DisplayName      = [string]$_.DisplayName
                GpoStatus        = [string]$_.GpoStatus
                ModificationTime = if ($_.PSObject.Properties['ModificationTime'] -and $_.ModificationTime) { ([datetime]$_.ModificationTime).ToString('yyyy-MM-dd') } else { '' }
                WmiFilter        = if ($_.PSObject.Properties['WmiFilter'] -and $_.WmiFilter) { [string]$_.WmiFilter.Name } else { 'None' }
            }
        })
    } catch {
        $errText = $_.Exception.Message
    }
    if ($IsDomainController -and (Get-Command Get-GPInheritance -ErrorAction SilentlyContinue) -and (Get-Command Get-ADDomain -ErrorAction SilentlyContinue)) {
        try {
            $domDn = (Get-ADDomain -Server 'localhost' -ErrorAction Stop).DistinguishedName
            $inh = Get-GPInheritance -Target $domDn -ErrorAction Stop
            if ($inh -and $inh.PSObject.Properties['GpoLinks'] -and $inh.GpoLinks) {
                $links = @($inh.GpoLinks | ForEach-Object {
                    [PSCustomObject]@{
                        DisplayName = [string]$_.DisplayName
                        Enabled     = [bool]$_.Enabled
                        Enforced    = [bool]$_.Enforced
                        Order       = if ($_.PSObject.Properties['Order']) { [int]$_.Order } else { 0 }
                    }
                })
            }
        } catch {
            if (-not $errText) { $errText = $_.Exception.Message }
        }
    }
    [PSCustomObject]@{
        Available = ($null -eq $errText -or $gpos.Count -gt 0)
        Gpos      = $gpos
        Links     = $links
        Error     = $errText
    }
}

function Get-AccountsSectionSummary {
    param($HostProfile)
    $users = @(); $groups = @(); $cleanup = @(); $errText = $null; $cleanupErr = $null
    try {
        $inv = Get-AccountInventory -DomainController ([bool]$HostProfile.IsDomainController)
        $users = @($inv.Users)
        $groups = @($inv.Groups)
        if ($HostProfile.IsDomainController) {
            try {
                $domSid = (Get-ADDomain -Server 'localhost' -ErrorAction Stop).DomainSID.Value
                $cleanup = @(Get-GroupCleanupPlan -Inventory $inv -DomainController $true -AdministratorSid "$domSid-500" -DefaultGroupSid "$domSid-513")
            } catch {
                $cleanupErr = $_.Exception.Message
            }
        }
    } catch {
        $errText = $_.Exception.Message
    }
    $gpoSummary = Get-GroupPolicySummary -IsDomainController ([bool]$HostProfile.IsDomainController)
    [PSCustomObject]@{
        Users        = $users
        Groups       = $groups
        CleanupPlan  = $cleanup
        GroupPolicy  = $gpoSummary
        Error        = $errText
        CleanupError = $cleanupErr
    }
}

function Get-HardeningSectionSummary {
    param([string]$LogsDirectory)
    $defender = $null; $defenderErr = $null
    $exclusions = @(); $exclErr = $null
    $secPolicy = @{}; $secErr = $null
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $prefs = Get-MpPreference -ErrorAction Stop
        $defender = [PSCustomObject]@{
            RealTimeEnabled = [bool]$mp.RealTimeProtectionEnabled
            BehaviorMonitor = [bool]$mp.BehaviorMonitorEnabled
            AntivirusSigAge = $mp.AntivirusSignatureAge
            PuaProtection   = [int]$prefs.PUAProtection
            TamperProtected = [bool]$mp.IsTamperProtected
        }
    } catch {
        $defenderErr = $_.Exception.Message
    }
    try {
        $exclusions = @(Get-DefenderExclusions)
    } catch {
        $exclErr = $_.Exception.Message
    }
    try {
        $secPolicy = Get-EffectiveSecuritySettings -ReportDirectory $LogsDirectory
    } catch {
        $secErr = $_.Exception.Message
    }
    [PSCustomObject]@{
        Defender          = $defender
        DefenderError     = $defenderErr
        Exclusions        = $exclusions
        ExclusionsError   = $exclErr
        SecurityPolicy    = $secPolicy
        SecurityPolicyErr = $secErr
    }
}

function Get-PaladwinState {
    param($SessionContext, $MonitorState, [switch]$ShowProgress)
    $stepLog = { param($Msg) if ($ShowProgress) { Write-Host "  ... $Msg" -ForegroundColor DarkCyan } }

    & $stepLog 'Host profile & network'
    $hp = Get-PaladwinHostProfile
    & $stepLog 'AD DS / AD CS status'
    $adInfo = Get-AdSectionSummary -HostProfile $hp -LogsDirectory $script:Workspace.LogsDirectory
    & $stepLog 'Accounts & groups inventory'
    $accounts = Get-AccountsSectionSummary -HostProfile $hp
    & $stepLog 'Firewall rules & visualization'
    $fwSummary = Get-FirewallQuickSummary
    $fwVis = Get-FirewallRuleVisualization -SessionContext $SessionContext
    & $stepLog 'Services, WinRM, hardening & audit policy'
    $winrm = Get-WinRmConfiguration
    $services = @(Get-ServiceHardeningInventory)
    $hardening = Get-HardeningSectionSummary -LogsDirectory $script:Workspace.LogsDirectory
    $auditPol = @(Get-AuditPolicyStatus)
    $hostsOverrides = @(Get-HostsFileOverrides)
    & $stepLog 'DNS status & probes'
    $dns = if ($hp.Profile -eq 'AD-DNS' -or $hp.HasDnsRole) { Get-DnsStatusSummary } else { $null }
    $dnsProbes = if ($SessionContext.DomainName) { @(Invoke-DnsQuickProbes -DomainName $SessionContext.DomainName) } else { @() }
    & $stepLog 'Persistence triage, tools, backups & actions'
    $scraper = @(Get-ScraperQuickSummary)
    $tools = @(Get-ToolInstallStatus -InstallDir $script:Workspace.BaseDirectory)
    $backups = @(Get-PaladwinBackups -BackupsDirectory $script:Workspace.BackupsDirectory)
    $recentActions = @(Get-PaladwinRecentActions -ActionsFile $script:Workspace.ActionsFile -Limit 30)
    $fallbacks = @(Get-FallbackScriptInventory -PaladwinRoot $script:PaladwinRoot)
    $monitorRows = if ($MonitorState) { @(Get-MonitorRows -State $MonitorState) } else { @() }
    $monitorActivity = if ($MonitorState) { @($MonitorState.Activity) } else { @() }

    [PSCustomObject]@{
        CollectedUtc    = [DateTimeOffset]::UtcNow.ToString('o')
        SessionContext  = $SessionContext
        HostProfile     = $hp
        AdInfo          = $adInfo
        Accounts        = $accounts
        Hardening       = $hardening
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
        RecentActions   = $recentActions
        Fallbacks       = $fallbacks
        MonitorRows     = $monitorRows
        MonitorActivity = $monitorActivity
    }
}

function Update-PaladwinStateMonitorOnly {
    param($State, $MonitorState)
    if (-not ($State -and $MonitorState)) { return }
    $State.MonitorRows = @(Get-MonitorRows -State $MonitorState)
    $State.MonitorActivity = @($MonitorState.Activity)

    # Overlay live Services collector snapshots onto AD, DNS, WinRM, and Hardening views
    # so stopping/starting a service reflects automatically without a full inventory reload.
    $svcLive = @{}
    foreach ($r in @($State.MonitorRows | Where-Object { $_.Section -eq 'Services' -and $_.Key -like 'svc/*' })) {
        if ($r.Summary -match '^([A-Za-z]+)\s*\(([^)]+)\)') {
            $svcLive[$r.Name] = @{ Status = $Matches[1]; StartType = $Matches[2] }
        }
    }
    if (-not $svcLive.Count) { return }
    if ($State.AdInfo -and $State.AdInfo.Services) {
        foreach ($s in @($State.AdInfo.Services)) {
            if ($svcLive.ContainsKey($s.Name)) {
                $s.Status = $svcLive[$s.Name].Status
                $s.StartType = $svcLive[$s.Name].StartType
            }
        }
    }
    if ($State.Dns -and $State.Dns.Services) {
        foreach ($s in @($State.Dns.Services)) {
            if ($svcLive.ContainsKey($s.Name)) {
                $s.Status = $svcLive[$s.Name].Status
                $s.StartType = $svcLive[$s.Name].StartType
            }
        }
    }
    if ($State.Services) {
        foreach ($s in @($State.Services)) {
            if ($svcLive.ContainsKey($s.Name)) {
                $s.Status = $svcLive[$s.Name].Status
                $s.StartType = $svcLive[$s.Name].StartType
            }
        }
    }
    if ($State.WinRm -and $svcLive.ContainsKey('WinRM')) {
        $State.WinRm.ServiceStatus = $svcLive['WinRM'].Status
        $State.WinRm.ServiceStartType = $svcLive['WinRM'].StartType
        if ($svcLive['WinRM'].Status -ne 'Running') {
            $State.WinRm.Error = "DOWN: WinRM service is $($svcLive['WinRM'].Status)"
        } elseif ($State.WinRm.Error -like 'DOWN:*') {
            $State.WinRm.Error = $null
        }
    }

    # Invalidate stale AD/DNS cached health indicators immediately when core services fail or live SRV probes fail.
    if ($State.AdInfo -and $State.AdInfo.Available) {
        $adDown = @($State.AdInfo.Services | Where-Object { $_.Name -in @('NTDS', 'Netlogon', 'Kdc', 'ADWS', 'W32Time') -and $_.Status -ne 'Running' })
        if ($adDown.Count) {
            $State.AdInfo.Error = "DOWN: $($adDown | ForEach-Object { "$($_.Name)=$($_.Status)" } | Join-String -Separator ', ')"
        } elseif ($State.AdInfo.Error -like 'DOWN:*') {
            $State.AdInfo.Error = $null
        }
    }

    if ($State.DnsProbes) {
        $dnsDownSvc = if ($svcLive.ContainsKey('DNS') -and $svcLive['DNS'].Status -ne 'Running') { $svcLive['DNS'].Status } else { $null }
        $liveDnsRows = @($State.MonitorRows | Where-Object { $_.Section -eq 'Dns' -and $_.Key -like 'dns/*' })
        $dnsBySrv = @{}
        foreach ($dr in $liveDnsRows) { $dnsBySrv[$dr.Name.ToLowerInvariant()] = $dr }

        foreach ($p in @($State.DnsProbes)) {
            if ($dnsDownSvc) {
                $p.Passed = $false
                $p.Details = "DOWN: DNS service is $dnsDownSvc"
            } else {
                foreach ($srvName in $dnsBySrv.Keys) {
                    if ($p.Check -like "*$srvName*") {
                        $dr = $dnsBySrv[$srvName]
                        $p.Passed = ($dr.Status -eq 'OK')
                        $p.Details = if ($p.Passed) { $dr.Summary } else { "FAIL ($($dr.Status)): $($dr.Summary)" }
                        break
                    }
                }
            }
        }
    }
}

function Get-ScoredServiceAlerts {
    param([object]$State)
    $adDownList = @()
    if ($State.AdInfo -and $State.AdInfo.Available) {
        $adDownList = @($State.AdInfo.Services | Where-Object { $_.Name -in @('NTDS', 'Netlogon', 'Kdc', 'ADWS', 'W32Time') -and $_.Status -ne 'Running' } | ForEach-Object { "$($_.Name)=$($_.Status)" })
    }
    $dnsReasons = [Collections.Generic.List[string]]::new()
    if ($State.Dns -and $State.Dns.Services) {
        $dnsSvc = $State.Dns.Services | Where-Object Name -EQ 'DNS' | Select-Object -First 1
        if ($dnsSvc -and $dnsSvc.Status -ne 'Running') { $dnsReasons.Add("DNS=$($dnsSvc.Status)") }
    }
    $dnsFailProbes = @($State.DnsProbes | Where-Object { -not $_.Passed }).Count
    if ($dnsFailProbes -gt 0 -and -not $dnsReasons.Count) {
        $dnsReasons.Add("$dnsFailProbes SRV probe(s) FAIL")
    }
    $winrmReason = ''
    if ($State.WinRm -and $State.WinRm.ServiceStatus -ne 'Running') {
        $winrmReason = "WinRM=$($State.WinRm.ServiceStatus)"
    }
    $downNames = [Collections.Generic.List[string]]::new()
    if ($adDownList.Count) { $downNames.Add('AD') }
    if ($dnsReasons.Count) { $downNames.Add('DNS') }
    if ($winrmReason)      { $downNames.Add('WinRM') }

    $summaryParts = [Collections.Generic.List[string]]::new()
    if ($adDownList.Count) { $summaryParts.Add("AD ($($adDownList -join ', '))") }
    if ($dnsReasons.Count) { $summaryParts.Add("DNS ($($dnsReasons -join ', '))") }
    if ($winrmReason)      { $summaryParts.Add($winrmReason) }

    [PSCustomObject]@{
        AdDown      = ($adDownList.Count -gt 0)
        AdDetail    = ($adDownList -join ', ')
        DnsDown     = ($dnsReasons.Count -gt 0)
        DnsDetail   = ($dnsReasons -join ', ')
        WinRmDown   = [bool]$winrmReason
        WinRmDetail = $winrmReason
        AnyDown     = ($downNames.Count -gt 0)
        DownNames   = $downNames.ToArray()
        BannerText  = if ($summaryParts.Count) { "SCORED SERVICE DOWN: $($summaryParts -join ' | ')" } else { '' }
    }
}

function Export-PaladwinSnapshot {
    param([object]$State, [string]$OutDirectory)
    $dir = if ($OutDirectory) { Initialize-PaladwinDirectory $OutDirectory -Private } else { $script:Workspace.LogsDirectory }
    $path = Join-Path $dir ("paladwin-snapshot-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8) + '.json')
    $exportObj = [ordered]@{
        CollectedUtc    = $State.CollectedUtc
        HostProfile     = $State.HostProfile
        SessionContext  = [ordered]@{
            Profile      = $State.SessionContext.Profile
            InternalCidr = $State.SessionContext.InternalCidr
            DomainName   = $State.SessionContext.DomainName
            WebProbeUrl  = $State.SessionContext.WebProbeUrl
        }
        AdInfo           = $State.AdInfo
        AccountCounts    = [ordered]@{
            Users       = if ($State.Accounts) { @($State.Accounts.Users).Count } else { 0 }
            Groups      = if ($State.Accounts) { @($State.Accounts.Groups).Count } else { 0 }
            CleanupPlan = if ($State.Accounts) { @($State.Accounts.CleanupPlan).Count } else { 0 }
        }
        Hardening        = $State.Hardening
        FirewallProfiles = $State.FirewallSummary.Profiles
        FirewallCounts   = [ordered]@{
            HardeningRules = $State.FirewallSummary.HardeningRuleCount
            ScopeConflicts = $State.FirewallView.ScopeConflicts.Count
            ScoredBlocks   = $State.FirewallView.ScoredBlocks.Count
            EditableLegacy = $State.FirewallView.EditableLegacy.Count
        }
        WinRm           = $State.WinRm
        Services        = $State.Services
        AuditPolicy     = $State.AuditPolicy
        HostsOverrides  = $State.HostsOverrides
        DnsProbes       = $State.DnsProbes
        ScraperCount    = @($State.Scraper).Count
        Tools           = $State.Tools
        Backups         = $State.Backups
        RecentActions   = $State.RecentActions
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
            $modDir = Split-Path -Parent $candidate
            Import-Module -Name $candidate -Force -ErrorAction Stop

            if ('Terminal.Gui.App.Application' -as [type]) { return $true }

            # PSTui may defer loading Terminal.Gui.dll until a cmdlet runs; explicitly load the bundled DLL if present.
            $tgDll = Get-ChildItem -LiteralPath $modDir -Filter 'Terminal.Gui.dll' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($tgDll) {
                Add-Type -Path $tgDll.FullName -ErrorAction Stop
                if ('Terminal.Gui.App.Application' -as [type]) { return $true }
                $loadedTg = [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Terminal.Gui' } | Select-Object -First 1
                $legacy = [bool]('Terminal.Gui.Application' -as [type])
                $ver = if ($loadedTg) { $loadedTg.GetName().Version } else { 'not-in-AppDomain' }
                $script:GuiLoadError = "Loaded $($tgDll.FullName) (v$ver), but Terminal.Gui.App.Application was missing (v1 Application=$legacy)."
            } else {
                $script:GuiLoadError = "Imported $candidate, but no Terminal.Gui.dll was found under $modDir."
            }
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

function Format-AsciiBar {
    param([int]$Value, [int]$Total, [int]$Width = 5)
    if ($Width -lt 2) { $Width = 2 }
    if ($Total -le 0) { return '[' + ('-' * $Width) + ']' }
    $clamped = [Math]::Max(0, [Math]::Min($Total, $Value))
    $filled = [int][Math]::Round(($clamped / [double]$Total) * $Width)
    return '[' + ('#' * $filled) + ('-' * ($Width - $filled)) + ']'
}

function Get-HomeCardData {
    param([object]$State)
    # Only the remaining modules not already covered by the persistent top two cards (AD & DNS, FW/WinRM/Audit).

    # 1. Accounts & Groups
    $ac = $State.Accounts
    $uTot = if ($ac -and -not $ac.Error) { @($ac.Users).Count } else { 0 }
    $uOn = if ($ac -and -not $ac.Error) { @($ac.Users | Where-Object Enabled).Count } else { 0 }
    $gTot = if ($ac -and -not $ac.Error) { @($ac.Groups).Count } else { 0 }
    $cleanCnt = if ($ac -and -not $ac.Error) { @($ac.CleanupPlan).Count } else { 0 }
    $acLine1 = if ($ac -and -not $ac.Error) { "Users   : $uTot ($uOn on / $($uTot - $uOn) off)" }
               elseif ($ac -and $ac.Error) { '[WARN] Accounts unavailable' }
               else { 'Users   : n/a' }
    $acLine2 = if ($ac -and $ac.PSObject.Properties['GroupPolicy'] -and $ac.GroupPolicy -and $ac.GroupPolicy.Available) {
        "Groups  : $gTot total | GPOs: $(@($ac.GroupPolicy.Gpos).Count)"
    } elseif ($ac -and -not $ac.Error) {
        "Groups  : $gTot total | GPOs: n/a"
    } else {
        'Groups  : n/a'
    }
    $acLine3 = if ($cleanCnt -gt 0) { "[WARN] Cleanup: $cleanCnt privileged" } else { '[OK  ] Cleanup: 0 flagged' }
    $acTone = if (($ac -and $ac.Error) -or $cleanCnt -gt 0) { 'Warn' } else { 'Ok' }

    # 2. Hardening (uses single Get-HardeningEvaluation source of truth)
    $hEval = Get-HardeningEvaluation -State $State
    $hdLine1 = "$(if ($hEval.FailCount -gt 0) { '[FAIL]' } elseif ($hEval.WarnCount -gt 0) { '[WARN]' } else { '[OK  ]' }) Issues  : $($hEval.TotalIssues) ($($hEval.FailCount) fail / $($hEval.WarnCount) warn)"
    $hdLine2 = "Services: $($hEval.SvcAttentionCount) needing attention"
    $hdLine3 = if ($State.Hardening -and $State.Hardening.Defender) {
        "Defender: RT=$($State.Hardening.Defender.RealTimeEnabled) | Sig=$($State.Hardening.Defender.AntivirusSigAge)d"
    } else {
        'Defender: n/a'
    }
    $hdTone = $hEval.Tone

    # 3. Scraper & Tools
    $scr = @($State.Scraper)
    $scrHigh = @($scr | Where-Object Severity -EQ 'HIGH').Count
    $scrWarn = @($scr | Where-Object Severity -EQ 'WARN').Count
    $tools = @($State.Tools)
    $toolsOk = @($tools | Where-Object Installed).Count
    $fbs = @($State.Fallbacks)
    $fbsOk = @($fbs | Where-Object Exists).Count
    $stTag = if ($scrHigh -gt 0) { '[WARN]' } else { '[OK  ]' }
    $stLine1 = "$stTag Scrape: $scrHigh HIGH | $scrWarn WARN"
    $stLine2 = "Tools  : $(Format-AsciiBar $toolsOk $tools.Count 5) $toolsOk/$($tools.Count) inst."
    $stLine3 = "Scripts: $(Format-AsciiBar $fbsOk $fbs.Count 4) $fbsOk/$($fbs.Count) ready"
    $stTone = if ($scrHigh -gt 0 -or ($tools.Count -gt 0 -and $toolsOk -lt $tools.Count) -or ($fbs.Count -gt 0 -and $fbsOk -lt $fbs.Count)) { 'Warn' } else { 'Ok' }

    # 4. Net & Backups
    $hp = $State.HostProfile
    $ap = @($State.AuditPolicy)
    $apOk = @($ap | Where-Object Compliant).Count
    $bkCnt = @($State.Backups).Count
    $actCnt = @($State.RecentActions).Count
    $nbLine1 = "Net    : $(@($hp.ListeningPorts).Count) listen | $($hp.ConnectionsCount) est."
    $nbLine2 = "Audit  : $(Format-AsciiBar $apOk $ap.Count 5) $apOk/$($ap.Count) OK"
    $nbLine3 = "Backups: $bkCnt saved | $actCnt actions"
    $nbTone = if ($ap.Count -gt 0 -and $apOk -lt $ap.Count) { 'Warn' } else { 'Ok' }

    @(
        [PSCustomObject]@{ Title = 'Accounts & Groups'; Tone = $acTone; Lines = @($acLine1, $acLine2, $acLine3) }
        [PSCustomObject]@{ Title = 'Hardening';         Tone = $hdTone; Lines = @($hdLine1, $hdLine2, $hdLine3) }
        [PSCustomObject]@{ Title = 'Scraper & Tools';   Tone = $stTone; Lines = @($stLine1, $stLine2, $stLine3) }
        [PSCustomObject]@{ Title = 'Net & Backups';     Tone = $nbTone; Lines = @($nbLine1, $nbLine2, $nbLine3) }
    )
}

function Get-HomeActivityLines {
    param([object]$State, [int]$Limit = 6)
    $out = [Collections.Generic.List[string]]::new()
    foreach ($a in @($State.MonitorActivity | Select-Object -First $Limit)) {
        $out.Add("$($a.Time) [$($a.Severity)] $($a.Category): $($a.Summary)")
    }
    if ($out.Count -lt $Limit) {
        $rem = $Limit - $out.Count
        foreach ($ev in @($State.MonitorRows | Where-Object Section -EQ 'Events' | Select-Object -First $rem)) {
            $out.Add("$($ev.Time) [$($ev.Status)] Events: $($ev.Summary)")
        }
    }
    if (-not $out.Count) {
        $out.Add('Monitoring active (RunspacePool max=2). Waiting for events or changes...')
    }
    return $out.ToArray()
}

function Get-BadgeTone {
    param([string]$Badge)
    if ($Badge -match '^\[(?:OK\s*|PASS|READY|ON\s*)\]$') { return 'Ok' }
    if ($Badge -match '^\[(?:FAIL|ERROR|ERR\s*|HIGH\s*)\]$') { return 'Fail' }
    if ($Badge -match '^\[(?:WARN|GAP|MISSING|REVIEW|MEDIUM)\]$') { return 'Warn' }
    if ($Badge -match '^\[(?:STALE|UNKNOWN|WAIT)\]$') { return 'Stale' }
    return 'Normal'
}

function Get-RowTone {
    param([string]$Line)
    if ($Line -match '^\s*---\s|^\s+\[(Essential|RemoteAccess|BaseSurface)\]\s*$|^\s+\[(AD|DNS|WinRM|Firewall|Other)\]\s+\(\d+\)\s*$') { return 'Header' }
    if ($Line -match '^\s*\*\*\*\s*\[FAIL\]') { return 'Fail' }
    if ($Line -match '^\s*(?:\d{2}:\d{2}:\d{2}\s+)?(\[(?:OK\s*|PASS|READY|FAIL|ERROR|ERR\s*|HIGH\s*|WARN|GAP|MISSING|REVIEW|MEDIUM|STALE|UNKNOWN|WAIT|INFO|ON\s*|OFF)\])') {
        return (Get-BadgeTone $Matches[1])
    }
    if ($Line -match 'SCORED_BLOCK|BLOCKS_SCORED|DOWN:|Error:|unavailable:') { return 'Fail' }
    if ($Line -match 'SCOPE_CONFLICT') { return 'Warn' }
    return 'Normal'
}

function Split-PaladwinLine {
    param([string]$Line)
    if ($Line -match '^\s*---\s|^\s+\[(Essential|RemoteAccess|BaseSurface)\]\s*$|^\s+\[(AD|DNS|WinRM|Firewall|Other)\]\s+\(\d+\)\s*$') {
        return [PSCustomObject]@{ Badge = ''; Body = $Line.TrimStart(); Tone = 'Header'; FullRow = $true }
    }
    if ($Line -match '^\s*\*\*\*\s*(\[FAIL\])\s*(.*)$') {
        return [PSCustomObject]@{ Badge = $Matches[1]; Body = $Matches[2]; Tone = 'Fail'; FullRow = $true }
    }
    if ($Line -match '^\s*(?:(\d{2}:\d{2}:\d{2})\s+)?(\[(?:OK\s*|PASS|READY|FAIL|ERROR|ERR\s*|HIGH\s*|WARN|GAP|MISSING|REVIEW|MEDIUM|STALE|UNKNOWN|WAIT|INFO|ON\s*|OFF)\])\s*(.*)$') {
        $bodyText = if ($Matches[1]) { "$($Matches[1]) $($Matches[3])" } else { $Matches[3] }
        return [PSCustomObject]@{ Badge = $Matches[2]; Body = $bodyText; Tone = (Get-BadgeTone $Matches[2]); FullRow = $false }
    }
    return [PSCustomObject]@{ Badge = ''; Body = $Line.TrimStart(); Tone = 'Normal'; FullRow = $false }
}

function Write-PaladwinConsoleLine {
    param([string]$Line)
    $trimmed = $Line.TrimStart()
    if ($trimmed.StartsWith('┌') -or $trimmed.StartsWith('└')) {
        Write-Host $Line -ForegroundColor White
        return
    }
    $innerMatch = [regex]::Match($Line, '^(│ )(.*)( │)$')
    if (-not $innerMatch.Success) {
        Write-Host $Line -ForegroundColor (Get-ConsoleLineColor $Line)
        return
    }
    $content = $innerMatch.Groups[2].Value
    $tone = Get-RowTone $content
    if ($tone -eq 'Header') {
        Write-Host '│ ' -ForegroundColor White -NoNewline
        Write-Host $content -ForegroundColor DarkYellow -NoNewline
        Write-Host ' │' -ForegroundColor White
        return
    }
    if ($content -match '^\s*\*\*\*\s*\[FAIL\]') {
        Write-Host '│ ' -ForegroundColor White -NoNewline
        Write-Host $content -ForegroundColor Red -NoNewline
        Write-Host ' │' -ForegroundColor White
        return
    }
    $tagMatch = [regex]::Match($content, '^(\s*(?:\d{2}:\d{2}:\d{2}\s+)?)(\[(?:OK\s*|PASS|READY|FAIL|ERROR|ERR\s*|HIGH\s*|WARN|GAP|MISSING|REVIEW|MEDIUM|STALE|UNKNOWN|WAIT|INFO|ON\s*|OFF)\])(.*)$')
    if ($tagMatch.Success) {
        $badgeColor = switch (Get-BadgeTone $tagMatch.Groups[2].Value) {
            'Fail'  { [ConsoleColor]::Red }
            'Stale' { [ConsoleColor]::Magenta }
            'Warn'  { [ConsoleColor]::Yellow }
            'Ok'    { [ConsoleColor]::Green }
            default { [ConsoleColor]::White }
        }
        Write-Host '│ ' -ForegroundColor White -NoNewline
        if ($tagMatch.Groups[1].Value) { Write-Host $tagMatch.Groups[1].Value -ForegroundColor White -NoNewline }
        Write-Host $tagMatch.Groups[2].Value -ForegroundColor $badgeColor -NoNewline
        Write-Host $tagMatch.Groups[3].Value -ForegroundColor White -NoNewline
        Write-Host ' │' -ForegroundColor White
        return
    }
    Write-Host $Line -ForegroundColor White
}

function Get-ConsoleLineColor {
    param([string]$Line)
    switch (Get-RowTone $Line) {
        'Header' { [ConsoleColor]::DarkYellow }
        'Fail'   { [ConsoleColor]::Red }
        'Stale'  { [ConsoleColor]::Magenta }
        'Warn'   { [ConsoleColor]::Yellow }
        'Ok'     { [ConsoleColor]::Green }
        default  { [ConsoleColor]::White }
    }
}

function Get-HardeningEvaluation {
    param([object]$State)
    $lblW = 30
    $hd = $State.Hardening
    $attention = [Collections.Generic.List[string]]::new()
    $defOk = [Collections.Generic.List[string]]::new()
    $polOk = [Collections.Generic.List[string]]::new()
    $exclOk = [Collections.Generic.List[string]]::new()
    $svcOkLines = [Collections.Generic.List[string]]::new()
    $failCount = 0
    $warnCount = 0
    $svcAttention = 0

    $addIssue = {
        param([string]$Tag, [string]$Label, [string]$Value)
        if ($Tag.Trim() -eq 'FAIL') { $script:tmpFail++ } else { $script:tmpWarn++ }
        $attention.Add("  [$Tag] $($Label.PadRight($lblW)) : $Value")
    }
    $script:tmpFail = 0
    $script:tmpWarn = 0

    if ($hd -and $hd.Defender) {
        $d = $hd.Defender
        if ($d.RealTimeEnabled) { $defOk.Add("  [OK  ] $('Real-time protection'.PadRight($lblW)) : On") }
        else { & $addIssue 'FAIL' 'Real-time protection' 'Off' }

        if ($d.BehaviorMonitor) { $defOk.Add("  [OK  ] $('Behavior monitoring'.PadRight($lblW)) : On") }
        else { & $addIssue 'WARN' 'Behavior monitoring' 'Off' }

        $sigDays = if ($null -ne $d.AntivirusSigAge) { [int]$d.AntivirusSigAge } else { -1 }
        if ($sigDays -ge 0 -and $sigDays -le 3) { $defOk.Add("  [OK  ] $('Defender signatures'.PadRight($lblW)) : $sigDays days old") }
        elseif ($sigDays -ge 4 -and $sigDays -le 7) { & $addIssue 'WARN' 'Defender signatures' "$sigDays days old" }
        elseif ($sigDays -gt 7) { & $addIssue 'FAIL' 'Defender signatures' "$sigDays days old" }
        else { & $addIssue 'WARN' 'Defender signatures' 'Unknown age' }

        if ($d.TamperProtected) { $defOk.Add("  [OK  ] $('Tamper protection'.PadRight($lblW)) : On") }
        else { & $addIssue 'WARN' 'Tamper protection' 'Off' }

        $puaTxt = switch ($d.PuaProtection) { 1 { 'Enabled' } 2 { 'Audit' } default { 'Off' } }
        if ($d.PuaProtection -eq 1) { $defOk.Add("  [OK  ] $('PUA protection'.PadRight($lblW)) : $puaTxt") }
        else { & $addIssue 'WARN' 'PUA protection' $puaTxt }
    } elseif ($hd -and $hd.DefenderError) {
        & $addIssue 'WARN' 'Defender status' "Unavailable ($($hd.DefenderError))"
    }

    $policySpecs = @(
        @{ Key = 'System Access/LockoutBadCount';     Label = 'Account lockout threshold' }
        @{ Key = 'System Access/ResetLockoutCount';   Label = 'Lockout counter reset' }
        @{ Key = 'System Access/LockoutDuration';     Label = 'Lockout duration' }
        @{ Key = 'System Access/MinimumPasswordLength'; Label = 'Minimum password length' }
        @{ Key = 'System Access/PasswordComplexity';  Label = 'Password complexity' }
        @{ Key = 'Kerberos Policy/MaxTicketAge';      Label = 'Kerberos ticket lifetime' }
        @{ Key = 'Kerberos Policy/MaxServiceAge';     Label = 'Kerberos service ticket' }
    )
    if ($hd -and $hd.SecurityPolicyErr) {
        & $addIssue 'WARN' 'Security policy' "Unavailable ($($hd.SecurityPolicyErr))"
    } elseif ($hd -and $hd.SecurityPolicy -and $hd.SecurityPolicy.Count) {
        foreach ($spec in $policySpecs) {
            if (-not $hd.SecurityPolicy.ContainsKey($spec.Key)) { continue }
            $rawVal = [string]$hd.SecurityPolicy[$spec.Key]
            $numVal = 0
            $isNum = [int]::TryParse($rawVal.Trim(), [ref]$numVal)
            $pTag = 'OK  '; $pVal = $rawVal
            switch ($spec.Key) {
                'System Access/LockoutBadCount' {
                    if ($isNum -and $numVal -eq 0) { $pTag = 'FAIL'; $pVal = 'Disabled (never locks out)' }
                    elseif ($isNum -and $numVal -le 10) { $pTag = 'OK  '; $pVal = "$numVal attempts" }
                    else { $pTag = 'WARN'; $pVal = "$rawVal attempts" }
                }
                'System Access/ResetLockoutCount' {
                    if ($isNum -and $numVal -ge 15) { $pTag = 'OK  '; $pVal = "$numVal min" }
                    else { $pTag = 'WARN'; $pVal = "$rawVal min" }
                }
                'System Access/LockoutDuration' {
                    if ($isNum -and ($numVal -ge 15 -or $numVal -eq -1)) { $pTag = 'OK  '; $pVal = if ($numVal -eq -1) { 'Manual unlock' } else { "$numVal min" } }
                    else { $pTag = 'WARN'; $pVal = "$rawVal min" }
                }
                'System Access/MinimumPasswordLength' {
                    if ($isNum -and $numVal -ge 14) { $pTag = 'OK  '; $pVal = "$numVal chars" }
                    elseif ($isNum -and $numVal -ge 10) { $pTag = 'WARN'; $pVal = "$numVal chars (target 14+)" }
                    else { $pTag = 'FAIL'; $pVal = "$rawVal chars (weak)" }
                }
                'System Access/PasswordComplexity' {
                    if ($isNum -and $numVal -eq 1) { $pTag = 'OK  '; $pVal = 'Enabled' }
                    else { $pTag = 'FAIL'; $pVal = 'Disabled' }
                }
                'Kerberos Policy/MaxTicketAge' {
                    if ($isNum -and $numVal -le 10 -and $numVal -gt 0) { $pTag = 'OK  '; $pVal = "$numVal hr" }
                    else { $pTag = 'WARN'; $pVal = "$rawVal hr" }
                }
                'Kerberos Policy/MaxServiceAge' {
                    if ($isNum -and $numVal -le 600 -and $numVal -gt 0) { $pTag = 'OK  '; $pVal = "$numVal min" }
                    else { $pTag = 'WARN'; $pVal = "$rawVal min" }
                }
            }
            if ($pTag -eq 'OK  ') { $polOk.Add("  [OK  ] $($spec.Label.PadRight($lblW)) : $pVal") }
            else { & $addIssue $pTag $spec.Label $pVal }
        }
    }

    if ($hd -and $hd.ExclusionsError) {
        & $addIssue 'WARN' 'Defender exclusions' "Unavailable ($($hd.ExclusionsError))"
    } elseif ($hd -and $hd.Exclusions -and @($hd.Exclusions).Count) {
        foreach ($ex in @($hd.Exclusions)) {
            & $addIssue 'WARN' "Exclusion ($($ex.Type))" ([string]$ex.Value)
        }
    } else {
        $exclOk.Add("  [OK  ] $('Defender exclusions'.PadRight($lblW)) : None configured")
    }

    $firstSvcGrp = $true
    foreach ($grp in @('Essential', 'RemoteAccess', 'BaseSurface')) {
        $grpSvcs = @($State.Services | Where-Object Group -EQ $grp)
        if (-not $grpSvcs.Count) { continue }
        $passingInGrp = [Collections.Generic.List[string]]::new()
        foreach ($sv in $grpSvcs) {
            # Print Spooler running on a DC is a critical risk (PrintNightmare).
            $tag = if ($sv.Name -eq 'Spooler' -and $sv.Status -eq 'Running') { 'FAIL' }
                   elseif ($grp -eq 'RemoteAccess' -and $sv.Status -eq 'Running') { 'FAIL' }
                   elseif ($grp -eq 'Essential' -and $sv.Status -ne 'Running' -and $sv.Name -ne 'TermService') { 'WARN' }
                   elseif ($grp -eq 'BaseSurface' -and $sv.Status -eq 'Running') { 'WARN' }
                   else { 'OK  ' }
            if ($tag -eq 'OK  ') {
                $passingInGrp.Add("    [OK  ] $($sv.Name.PadRight($lblW - 2)) : $($sv.Status) ($($sv.StartType))")
            } else {
                $svcAttention++
                & $addIssue $tag "Service $($sv.Name)" "$($sv.Status) ($($sv.StartType))"
            }
        }
        if ($passingInGrp.Count) {
            if (-not $firstSvcGrp) { $svcOkLines.Add('') }
            $firstSvcGrp = $false
            $svcOkLines.Add("  [$grp]")
            foreach ($p in $passingInGrp) { $svcOkLines.Add($p) }
        }
    }

    $failCount = [int]$script:tmpFail
    $warnCount = [int]$script:tmpWarn
    $totalIssues = $failCount + $warnCount
    $orderedAttention = @($attention | Where-Object { $_ -match '\[FAIL\]' }) + @($attention | Where-Object { $_ -notmatch '\[FAIL\]' })
    $tone = if ($failCount -gt 0) { 'Fail' } elseif ($warnCount -gt 0) { 'Warn' } else { 'Ok' }

    [PSCustomObject]@{
        Attention         = $orderedAttention
        DefenderOk        = $defOk.ToArray()
        PolicyOk          = $polOk.ToArray()
        ExclusionsOk      = $exclOk.ToArray()
        ServicesOk        = $svcOkLines.ToArray()
        FailCount         = $failCount
        WarnCount         = $warnCount
        TotalIssues       = $totalIssues
        SvcAttentionCount = $svcAttention
        Tone              = $tone
    }
}

function Get-SectionAlertBadges {
    param([object]$State)
    $alerts = Get-ScoredServiceAlerts -State $State
    $adBad = @($State.AdInfo.Services | Where-Object { $_.Status -ne 'Running' -and $_.Name -in @('NTDS', 'Netlogon', 'Kdc', 'ADWS', 'W32Time') }).Count
    $dnsBad = @($State.DnsProbes | Where-Object { -not $_.Passed }).Count
    if ($alerts.DnsDown -and $dnsBad -eq 0) { $dnsBad = 1 }
    $winrmBad = if ($alerts.WinRmDown) { 1 } else { 0 }
    $acctWarn = if ($State.Accounts) { @($State.Accounts.CleanupPlan).Count } else { 0 }
    # Single source of truth shared with Hardening summary card, Home card, and Hardening view.
    $hardEval = Get-HardeningEvaluation -State $State
    $fwWarn = $State.FirewallView.ScopeConflicts.Count + $State.FirewallView.ScoredBlocks.Count
    $logGap = @($State.AuditPolicy | Where-Object { -not $_.Compliant }).Count
    @{
        'AD'                = $adBad
        'DNS'               = $dnsBad
        'WinRM'             = $winrmBad
        'Accounts & Groups' = $acctWarn
        'Hardening'         = $hardEval.TotalIssues
        'Firewall'          = $fwWarn
        'Logs & Audit'      = $logGap
        'Scraper'           = @($State.Scraper | Where-Object { $_.Severity -in @('HIGH', 'WARN') }).Count
    }
}

$script:PaladwinSplash = @'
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
'@

$script:PaladwinBanner = (@'
   ___  ___   __   ___   ___ _      _______  __
  / _ \/ _ | / /  / _ | / _ \ | /| / /  _/ |/ /
 / ___/ __ |/ /__/ __ |/ // / |/ |/ // //    / 
/_/  /_/ |_/____/_/ |_/____/|__/|__/___/_/|_/  
'@ -split '\r?\n')

$script:SectionNames = @('Home', 'AD', 'DNS', 'WinRM', 'Accounts & Groups', 'Hardening', 'Scraper', 'Tools', 'Firewall', 'Net & Queries', 'Logs & Audit', 'Backups & Actions')
$script:ShortNav = @('1:Home', '2:AD', '3:DNS', '4:WinRM', '5:Accts', '6:Hard', '7:Scrp', '8:Tools', '9:FW', '0:Net', '-:Logs', '=:Bkup')

function Get-SectionSummaryCard {
    param([object]$State, [string]$Section)
    $alerts = Get-ScoredServiceAlerts -State $State
    switch ($Section) {
        'AD' {
            $svcs = if ($State.AdInfo) { @($State.AdInfo.Services) } else { @() }
            $up = @($svcs | Where-Object Status -EQ 'Running').Count
            $bk = @($State.Backups | Where-Object { $_.Kind -in @('AD', 'Other') }).Count
            $kVer = if ($State.AdInfo -and $State.AdInfo.Krbtgt) { "v$($State.AdInfo.Krbtgt.Version)" } else { 'n/a' }
            $tone = if ($alerts.AdDown) { 'Fail' } elseif ($svcs.Count -gt 0 -and $up -lt $svcs.Count) { 'Warn' } else { 'Ok' }
            [PSCustomObject]@{ Title = 'AD Overview'; Tone = $tone; Lines = @(
                "Services : $(Format-AsciiBar $up $svcs.Count 6) $up/$($svcs.Count) Running | krbtgt=$kVer"
                "AD CS Web: $(if ($State.AdInfo) { $State.AdInfo.AdcsWeb } else { 'n/a' }) | AD/Other Backups: $bk"
            ) }
        }
        'DNS' {
            $probes = @($State.DnsProbes)
            $pOk = @($probes | Where-Object Passed).Count
            $zones = if ($State.Dns) { @($State.Dns.Zones).Count } else { 0 }
            $bk = @($State.Backups | Where-Object Kind -EQ 'DNS').Count
            $tone = if ($alerts.DnsDown) { 'Fail' } elseif ($probes.Count -gt 0 -and $pOk -lt $probes.Count) { 'Warn' } else { 'Ok' }
            [PSCustomObject]@{ Title = 'DNS Overview'; Tone = $tone; Lines = @(
                "Probes   : $(Format-AsciiBar $pOk $probes.Count 6) $pOk/$($probes.Count) PASS | Zones: $zones"
                "Backups  : $bk saved | Console keys: [D] DNS Backup | [L] DNS Logging"
            ) }
        }
        'WinRM' {
            $w = $State.WinRm
            $bk = @($State.Backups | Where-Object Kind -EQ 'WinRM').Count
            $tone = if ($alerts.WinRmDown) { 'Fail' } elseif ($w -and $w.Error) { 'Warn' } else { 'Ok' }
            [PSCustomObject]@{ Title = 'WinRM Overview'; Tone = $tone; Lines = @(
                "Service  : $(if ($w) { "$($w.ServiceStatus) ($($w.ServiceStartType)) | CBT=$($w.CbtHardeningLevel)" } else { 'Unknown' })"
                "Listeners: $(if ($w) { @($w.Listeners).Count } else { 0 }) | FW Rules: $(if ($w) { @($w.FirewallRules).Count } else { 0 }) | Backups: $bk"
            ) }
        }
        'Accounts & Groups' {
            $ac = $State.Accounts
            $uTot = if ($ac -and -not $ac.Error) { @($ac.Users).Count } else { 0 }
            $uOn = if ($ac -and -not $ac.Error) { @($ac.Users | Where-Object Enabled).Count } else { 0 }
            $gTot = if ($ac -and -not $ac.Error) { @($ac.Groups).Count } else { 0 }
            $cCnt = if ($ac -and -not $ac.Error) { @($ac.CleanupPlan).Count } else { 0 }
            $gpoText = if ($ac -and $ac.PSObject.Properties['GroupPolicy'] -and $ac.GroupPolicy -and $ac.GroupPolicy.Available) { "$(@($ac.GroupPolicy.Gpos).Count) GPOs ($(@($ac.GroupPolicy.Links).Count) root links)" } else { 'n/a' }
            $tone = if ($ac -and $ac.Error) { 'Warn' } elseif ($cCnt -gt 0) { 'Warn' } else { 'Ok' }
            [PSCustomObject]@{ Title = 'Accounts & GPO Overview'; Tone = $tone; Lines = @(
                "Users    : $uTot ($uOn enabled / $($uTot - $uOn) disabled) | Groups: $gTot"
                "Cleanup  : $cCnt flagged | Group Policy: $gpoText"
            ) }
        }
        'Hardening' {
            $hEval = Get-HardeningEvaluation -State $State
            [PSCustomObject]@{ Title = 'Hardening Overview'; Tone = $hEval.Tone; Lines = @(
                "Issues   : $($hEval.TotalIssues) total ($($hEval.FailCount) fail / $($hEval.WarnCount) warn)"
                "Services : $($hEval.SvcAttentionCount) needing attention | Failures shown first in Needs Attention"
            ) }
        }
        'Scraper' {
            $scr = @($State.Scraper)
            $hi = @($scr | Where-Object Severity -EQ 'HIGH').Count
            $wa = @($scr | Where-Object Severity -EQ 'WARN').Count
            $tone = if ($hi -gt 0) { 'Fail' } elseif ($wa -gt 0) { 'Warn' } else { 'Ok' }
            [PSCustomObject]@{ Title = 'Scraper Overview'; Tone = $tone; Lines = @(
                "Findings : $hi HIGH | $wa WARN | $($scr.Count) total"
                "Console  : [S] Hotspot Scrape Scan (read-only triage)"
            ) }
        }
        'Tools' {
            $tools = @($State.Tools)
            $tOk = @($tools | Where-Object Installed).Count
            $fbs = @($State.Fallbacks)
            $fOk = @($fbs | Where-Object Exists).Count
            $tone = if ($tools.Count -gt 0 -and $tOk -lt $tools.Count) { 'Warn' } else { 'Ok' }
            [PSCustomObject]@{ Title = 'Tools Overview'; Tone = $tone; Lines = @(
                "Tools    : $(Format-AsciiBar $tOk $tools.Count 6) $tOk/$($tools.Count) installed | Scripts: $fOk/$($fbs.Count)"
                "Action   : Enter on a tool row or F12 -> Install Tool... (modal menu)"
            ) }
        }
        'Firewall' {
            $fv = $State.FirewallView
            $profs = if ($fv) { @($fv.Profiles) } else { @() }
            $pOn = @($profs | Where-Object Enabled).Count
            $conf = if ($fv) { @($fv.ScopeConflicts).Count } else { 0 }
            $blk = if ($fv) { @($fv.ScoredBlocks).Count } else { 0 }
            $tone = if ($blk -gt 0 -or ($profs.Count -gt 0 -and $pOn -lt $profs.Count)) { 'Fail' } elseif ($conf -gt 0) { 'Warn' } else { 'Ok' }
            [PSCustomObject]@{ Title = 'Firewall Overview'; Tone = $tone; Lines = @(
                "Profiles : $(Format-AsciiBar $pOn $profs.Count 3) $pOn/$($profs.Count) On | Conflicts: $conf | Scored Blk: $blk"
                "Rules    : $(if ($fv) { @($fv.Rows).Count } else { 0 }) active | Legacy editable: $(if ($fv) { @($fv.EditableLegacy).Count } else { 0 })"
            ) }
        }
        'Net & Queries' {
            $hp = $State.HostProfile
            $evCnt = @($State.MonitorRows | Where-Object Section -EQ 'Events').Count
            [PSCustomObject]@{ Title = 'Network Overview'; Tone = 'Ok'; Lines = @(
                "Ports    : $(@($hp.ListeningPorts).Count) listening | $($hp.ConnectionsCount) active est. | Hosts: $(@($State.HostsOverrides).Count)"
                "Monitor  : $evCnt collected event entries | Live IP/DNS/GW checks active"
            ) }
        }
        'Logs & Audit' {
            $ap = @($State.AuditPolicy)
            $apOk = @($ap | Where-Object Compliant).Count
            $tone = if ($ap.Count -gt 0 -and $apOk -lt $ap.Count) { 'Warn' } else { 'Ok' }
            [PSCustomObject]@{ Title = 'Logs & Audit Overview'; Tone = $tone; Lines = @(
                "AuditPol : $(Format-AsciiBar $apOk $ap.Count 6) $apOk/$($ap.Count) compliant | Activity: $(@($State.MonitorActivity).Count)"
                "Console  : [A] Apply AuditPol & PS Logging | [L] Enable DNS Logging"
            ) }
        }
        default {
            $bks = @($State.Backups)
            [PSCustomObject]@{ Title = 'Backups & Actions Overview'; Tone = 'Ok'; Lines = @(
                "Backups  : $($bks.Count) total (AD=$(@($bks|Where-Object Kind -EQ 'AD').Count) DNS=$(@($bks|Where-Object Kind -EQ 'DNS').Count) WinRM=$(@($bks|Where-Object Kind -EQ 'WinRM').Count) FW=$(@($bks|Where-Object Kind -EQ 'Firewall').Count))"
                "Actions  : $(@($State.RecentActions).Count) logged | Press F12 for Actions menu & legacy scripts"
            ) }
        }
    }
}

function Start-PaladwinApp {
    param([Parameter(Mandatory = $true)][string]$AppName)
    $sys32 = Join-Path $env:SystemRoot 'System32'
    switch ($AppName) {
        'DnsMgmt' {
            $msc = Join-Path $sys32 'dnsmgmt.msc'
            if (-not (Test-Path -LiteralPath $msc -PathType Leaf)) { return 'dnsmgmt.msc not found (RSAT DNS tools missing).' }
            Start-Process -FilePath 'mmc.exe' -ArgumentList $msc | Out-Null
            return 'Opened DNS Manager (dnsmgmt.msc).'
        }
        'ADUC' {
            $msc = Join-Path $sys32 'dsa.msc'
            if (-not (Test-Path -LiteralPath $msc -PathType Leaf)) { return 'dsa.msc not found (RSAT ADUC missing).' }
            Start-Process -FilePath 'mmc.exe' -ArgumentList $msc | Out-Null
            return 'Opened Active Directory Users & Computers (dsa.msc).'
        }
        'GPO' {
            $gpmc = Join-Path $sys32 'gpmc.msc'
            $gpedit = Join-Path $sys32 'gpedit.msc'
            if (Test-Path -LiteralPath $gpmc -PathType Leaf) {
                Start-Process -FilePath 'mmc.exe' -ArgumentList $gpmc | Out-Null
                return 'Opened Group Policy Management (gpmc.msc).'
            }
            if (Test-Path -LiteralPath $gpedit -PathType Leaf) {
                Start-Process -FilePath 'mmc.exe' -ArgumentList $gpedit | Out-Null
                return 'Opened Local Group Policy Editor (gpedit.msc).'
            }
            return 'Neither gpmc.msc nor gpedit.msc was found.'
        }
        'Defender' {
            try {
                Start-Process -FilePath 'windowsdefender:' -ErrorAction Stop | Out-Null
                return 'Opened Windows Security (Defender).'
            } catch {
                try {
                    Start-Process -FilePath 'ms-settings:windowsdefender' -ErrorAction Stop | Out-Null
                    return 'Opened Windows Defender settings.'
                } catch {
                    return 'Defender UI is unavailable on this Server install.'
                }
            }
        }
        'Firewall' {
            $msc = Join-Path $sys32 'wf.msc'
            if (-not (Test-Path -LiteralPath $msc -PathType Leaf)) { return 'wf.msc not found.' }
            Start-Process -FilePath 'mmc.exe' -ArgumentList $msc | Out-Null
            return 'Opened Firewall with Advanced Security (wf.msc).'
        }
        'Ncpa' {
            Start-Process -FilePath 'control.exe' -ArgumentList 'ncpa.cpl' | Out-Null
            return 'Opened Network Connections (ncpa.cpl).'
        }
        default {
            return "Unknown launcher: $AppName"
        }
    }
}

function Start-PaladwinLegacyScript {
    param([Parameter(Mandatory = $true)][string]$ScriptName)
    $path = Join-Path $script:PaladwinRoot (Join-Path 'shed-scripts' $ScriptName)
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Script not found: $path"
    }
    $winPs = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $exe = if (Test-Path -LiteralPath $winPs -PathType Leaf) { $winPs } else { 'pwsh' }
    Start-Process -FilePath $exe -ArgumentList @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$path`"") -ErrorAction Stop | Out-Null
    return "Launched $ScriptName in a new PowerShell window."
}

function Invoke-PaladwinToolInstall {
    param([Parameter(Mandatory = $true)][string]$ToolName)
    $dlDir = $script:Workspace.DownloadsDirectory
    $baseDir = $script:Workspace.BaseDirectory
    $actFile = $script:Workspace.ActionsFile
    switch ($ToolName) {
        'Sysinternals'                    { return (Install-SysinternalsSuite -InstallDir $baseDir -DownloadsDir $dlDir -ActionsFile $actFile) }
        'Npcap'                           { return (Install-CompetitionPackageDirect -Package 'Npcap' -DownloadsDir $dlDir -ActionsFile $actFile) }
        'Mozilla.Firefox'                 { return (Install-CompetitionPackageDirect -Package 'Firefox' -DownloadsDir $dlDir -ActionsFile $actFile) }
        '7zip.7zip'                       { return (Install-CompetitionPackageDirect -Package '7Zip' -DownloadsDir $dlDir -ActionsFile $actFile) }
        'BiniSoft.WindowsFirewallControl' { return (Install-CompetitionPackageDirect -Package 'WindowsFirewallControl' -DownloadsDir $dlDir -ActionsFile $actFile) }
        default                           { return (Invoke-FullShedInstallsScript -PaladwinRoot $script:PaladwinRoot) }
    }
}

function Get-SectionLines {
    param([object]$State, [string]$Section)
    switch ($Section) {
        'Home' {
            $hp = $State.HostProfile
            $alerts = Get-ScoredServiceAlerts -State $State
            $svcBad = @($State.Services | Where-Object { ($_.Group -eq 'Essential' -and $_.Status -ne 'Running') -or ($_.Group -eq 'RemoteAccess' -and $_.Status -eq 'Running') }).Count
            $apOk = @($State.AuditPolicy | Where-Object Compliant).Count
            $probeOk = @($State.DnsProbes | Where-Object Passed).Count
            $acctText = if ($State.Accounts -and -not $State.Accounts.Error) { "$($State.Accounts.Users.Count) users | $($State.Accounts.Groups.Count) groups | $($State.Accounts.CleanupPlan.Count) cleanup" } elseif ($State.Accounts -and $State.Accounts.Error) { "Unavailable ($($State.Accounts.Error))" } else { 'n/a' }
            $defText = if ($State.Hardening -and $State.Hardening.Defender) { "RT=$($State.Hardening.Defender.RealTimeEnabled) PUA=$($State.Hardening.Defender.PuaProtection) Excl=$($State.Hardening.Exclusions.Count)" } elseif ($State.Hardening -and $State.Hardening.DefenderError) { 'Defender unavailable' } else { 'n/a' }
            $banner = if ($alerts.AnyDown) { @("*** [FAIL] $($alerts.BannerText) ***", '') } else { @() }
            $banner + @(
                "Host       : $($hp.HostName) ($($hp.Profile)) | CIDR: $($State.SessionContext.InternalCidr)"
                "AD         : $(if ($alerts.AdDown) { "[FAIL] DOWN: $($alerts.AdDetail)" } elseif ($State.AdInfo.Available) { "[OK  ] AD DS/CS active ($($State.AdInfo.Services.Count) services)" } else { $State.AdInfo.Note })"
                "DNS        : $(if ($alerts.DnsDown) { "[FAIL] DOWN: $($alerts.DnsDetail)" } elseif ($State.Dns) { "[OK  ] $($State.Dns.Zones.Count) zones | Probes: $probeOk/$($State.DnsProbes.Count) PASS" } else { 'Not installed' })"
                "WinRM      : $(if ($alerts.WinRmDown) { "[FAIL] DOWN: $($alerts.WinRmDetail)" } else { "[OK  ] $($State.WinRm.ServiceStatus) ($($State.WinRm.ServiceStartType)) | CBT=$($State.WinRm.CbtHardeningLevel)" })"
                "Accounts   : $acctText"
                "Hardening  : $svcBad svc attention | $defText"
                "Scrape     : $($State.Scraper.Count) findings | Tools: $(@($State.Tools | Where-Object Installed).Count)/$($State.Tools.Count)"
                "Firewall   : $($State.FirewallView.ScopeConflicts.Count) conflicts | $($State.FirewallView.ScoredBlocks.Count) scored blk | $($State.FirewallView.EditableLegacy.Count) legacy"
                "Net        : $($hp.ListeningPorts.Count) listening | $($hp.ConnectionsCount) active est. | Hosts: $($State.HostsOverrides.Count)"
                "Logs/Audit : $apOk/$($State.AuditPolicy.Count) AuditPol OK | $($State.Backups.Count) backups | $(@($State.RecentActions).Count) actions"
            )
        }
        'AD' {
            $ad = $State.AdInfo
            $alerts = Get-ScoredServiceAlerts -State $State
            $lines = @()
            if ($alerts.AdDown) {
                $lines += @("*** [FAIL] AD DOWN: $($alerts.AdDetail) ***", '')
            }
            $lines += @($ad.Note, '', '--- AD DS & AD CS Services ---')
            $lines += @($ad.Services | ForEach-Object {
                $tag = if ($_.Status -eq 'Running') { 'OK  ' } elseif ($_.Name -in @('NTDS', 'Netlogon', 'Kdc', 'ADWS', 'W32Time')) { 'FAIL' } else { 'WARN' }
                "  [$tag] $($_.Name.PadRight(12)) : $($_.Status.PadRight(13)) ($($_.StartType))"
            })
            $lines += @('', '--- Kerberos (krbtgt) ---')
            if ($ad.Krbtgt) {
                $kVer = [int]$ad.Krbtgt.Version
                $kTag = if ($kVer -le 2) { 'WARN' } else { 'OK  ' }
                $kNote = if ($kVer -le 2) { "$kVer (often never rotated since domain creation; verify Last Reset)" } else { "$kVer" }
                $lines += @(
                    "  [$kTag] Key Version       : $kNote"
                    "  Last Reset (UTC)  : $($ad.Krbtgt.LastSetUtc.ToString('u'))"
                    "  Next Recommended  : $($ad.Krbtgt.RecommendedAfterUtc.ToString('u'))"
                    "  Policy Verified   : $($ad.Krbtgt.PolicyVerified) | Replication Ready: $($ad.Krbtgt.ReplicationReady)"
                )
            } elseif ($ad.Error) {
                $lines += "  [WARN] Status unavailable: $($ad.Error)"
            } else {
                $lines += '  Not applicable on this host.'
            }
            $adBackups = @($State.Backups | Where-Object { $_.Kind -in @('AD', 'Other') })
            $lines += @('', '--- AD / Related Backups ---')
            if ($adBackups.Count) {
                $lines += @($adBackups | ForEach-Object { "  [OK  ] [$($_.Kind)] $($_.Name) | $($_.Path)" })
            } else {
                $lines += '  [WARN] No AD backups found yet under backups\.'
            }
            $lines
        }
        'DNS' {
            if (-not $State.Dns) {
                @('DNS role is not installed on this host.')
            } else {
                $d = $State.Dns
                $alerts = Get-ScoredServiceAlerts -State $State
                $dnsBackups = @($State.Backups | Where-Object Kind -EQ 'DNS')
                $head = if ($alerts.DnsDown) {
                    @("*** [FAIL] DNS DOWN: $($alerts.DnsDetail) ***", '')
                } else { @() }
                $head +
                @('--- DNS & AD Core Services ---') +
                @($d.Services | ForEach-Object {
                    $tag = if ($_.Status -eq 'Running') { 'OK  ' } else { 'FAIL' }
                    "  [$tag] $($_.Name.PadRight(10)) : $($_.Status.PadRight(10)) ($($_.StartType))"
                }) +
                @('', '--- Zones (Regular & AD-Integrated) ---') +
                @($d.Zones | ForEach-Object { "  $($_.ZoneName) | $($_.ZoneType) | DS=$($_.IsDsIntegrated) | Update=$($_.DynamicUpdate) | Paused=$($_.IsPaused)" }) +
                @('', '--- DNS Configuration ---') +
                @("  Forwarders : $($d.Forwarders -join ', ')") +
                @(if ($d.Logging) {
                    $dnsLogOk = ($d.Logging.Queries -and $d.Logging.AnalyticalLogEnabled)
                    "  [$(if ($dnsLogOk) { 'OK  ' } else { 'WARN' })] Logging    : Level=$($d.Logging.EventLogLevel) Queries=$($d.Logging.Queries) Analytical=$($d.Logging.AnalyticalLogEnabled)"
                } else { '  [WARN] Logging    : Unavailable' }) +
                @('', '--- AD Locator & DNS Probes ---') +
                @($State.DnsProbes | ForEach-Object { "  [$(if($_.Passed){'PASS'}else{'FAIL'})] $($_.Check) -> $($_.Details)" }) +
                @('', '--- DNS Backups ([D] Backup | [Z] Restore) ---') +
                @(if ($dnsBackups.Count) { $dnsBackups | ForEach-Object { "  [OK  ] $($_.Name) | $($_.Path)" } } else { '  [WARN] No DNS backups saved yet.' })
            }
        }
        'Accounts & Groups' {
            $ac = $State.Accounts
            if (-not $ac) {
                @('Accounts & Groups data not collected.')
            } elseif ($ac.Error) {
                @("Error: $($ac.Error)")
            } else {
                $enabled = @($ac.Users | Where-Object Enabled).Count
                $disabled = @($ac.Users | Where-Object { -not $_.Enabled }).Count
                $lines = @(
                    '--- Summary ---'
                    "  Users  : $($ac.Users.Count) total ($enabled enabled, $disabled disabled)"
                    "  Groups : $($ac.Groups.Count) total"
                    ''
                    '--- Privileged Group Cleanup Preview (Read-Only) ---'
                )
                if ($ac.CleanupError) {
                    $lines += "  Cleanup preview unavailable: $($ac.CleanupError)"
                } elseif ($ac.CleanupPlan.Count) {
                    $lines += @($ac.CleanupPlan | ForEach-Object {
                        "  [WARN] $($_.Account) -> $($_.Group) [$($_.Action)]"
                    })
                } else {
                    $lines += '  [OK  ] No non-standard privileged memberships flagged.'
                }
                $lines += @('', '--- Group Policy (GPOs) ---')
                $gpoInfo = if ($ac.PSObject.Properties['GroupPolicy']) { $ac.GroupPolicy } else { $null }
                if (-not $gpoInfo) {
                    $lines += '  Group Policy data not collected.'
                } elseif ($gpoInfo.Error -and @($gpoInfo.Gpos).Count -eq 0) {
                    $lines += "  [WARN] $($gpoInfo.Error)"
                } else {
                    if (@($gpoInfo.Gpos).Count) {
                        $lines += @($gpoInfo.Gpos | ForEach-Object {
                            $gTag = if ($_.GpoStatus -match 'Disabled') { 'WARN' } else { 'OK  ' }
                            "  [$gTag] $($_.DisplayName.PadRight(32)) | $($_.GpoStatus.PadRight(22)) | Mod=$($_.ModificationTime) | WMI=$($_.WmiFilter)"
                        })
                    } else {
                        $lines += '  No GPOs returned.'
                    }
                    $lines += @('', '--- Domain Root GPO Links ---')
                    if (@($gpoInfo.Links).Count) {
                        $lines += @($gpoInfo.Links | Sort-Object Order | ForEach-Object {
                            $lTag = if ($_.Enabled) { 'ON ' } else { 'OFF' }
                            "  [$lTag] #$($_.Order) $($_.DisplayName) | Enforced=$($_.Enforced)"
                        })
                    } else {
                        $lines += '  No domain-root GPO links found (or unavailable).'
                    }
                }
                $lines += @('', '--- AD / Local Users ---')
                $lines += @($ac.Users | Sort-Object @{ Expression = 'Enabled'; Descending = $true }, Name | Select-Object -First 60 | ForEach-Object {
                    $stateTag = if ($_.Enabled) { 'ON ' } else { 'OFF' }
                    $pwSet = if ($_.PasswordLastSet) { ([datetime]$_.PasswordLastSet).ToString('yyyy-MM-dd') } else { 'never' }
                    $grpCnt = @($_.MemberOf).Count
                    "  [$stateTag] $($_.Name.PadRight(22)) | PwSet=$pwSet | Groups=$grpCnt"
                })
                $lines
            }
        }
        'Hardening' {
            # Single source of truth: issues live once at top in Needs Attention; passing checks live below.
            $hEval = Get-HardeningEvaluation -State $State
            $lines = @('--- Needs Attention ---')
            if ($hEval.Attention.Count) { $lines += $hEval.Attention } else { $lines += '  [OK  ] No hardening issues flagged.' }
            if ($hEval.DefenderOk.Count)   { $lines += @('', '--- Passing: Windows Defender ---') + $hEval.DefenderOk }
            if ($hEval.PolicyOk.Count)     { $lines += @('', '--- Passing: Security Policy ---') + $hEval.PolicyOk }
            if ($hEval.ExclusionsOk.Count) { $lines += @('', '--- Passing: Defender Exclusions ---') + $hEval.ExclusionsOk }
            if ($hEval.ServicesOk.Count)   { $lines += @('', '--- Passing: Services ---') + $hEval.ServicesOk }
            $lines
        }
        'WinRM' {
            $w = $State.WinRm
            $alerts = Get-ScoredServiceAlerts -State $State
            $winrmBackups = @($State.Backups | Where-Object Kind -EQ 'WinRM')
            $winrmHead = if ($alerts.WinRmDown) {
                @("*** [FAIL] WinRM DOWN: $($alerts.WinRmDetail) ***", '')
            } else { @() }
            $winrmTag = if ($w.ServiceStatus -eq 'Running') { 'OK  ' } else { 'FAIL' }
            $winrmHead + @(
                '--- WinRM Configuration ---'
                "  [$winrmTag] Service         : $($w.ServiceStatus) ($($w.ServiceStartType))"
                "  Unencrypted           : $($w.AllowUnencrypted)"
                "  Service Basic         : $($w.ServiceBasicAuth)"
                "  Client Basic          : $($w.ClientBasicAuth)"
                "  CBT Level             : $($w.CbtHardeningLevel)"
                $(if ($w.Error) { "  Note                  : $($w.Error)" } else { '  WSMan Status          : Readable' })
                ''
                '--- Listeners ---'
            ) + @($w.Listeners | ForEach-Object { "  $($_.Transport) $($_.Address):$($_.Port) enabled=$($_.Enabled)" }) + @(
                ''
                '--- WinRM Firewall Rules ---'
            ) + @($w.FirewallRules | ForEach-Object { "  $($_.Action.PadRight(5)) | $($_.Name) | Port=$($_.LocalPort) | Src=$($_.RemoteAddress)" }) + @(
                ''
                '--- WinRM Backups ([B] Backup) ---'
            ) + @(if ($winrmBackups.Count) { $winrmBackups | ForEach-Object { "  [OK  ] $($_.Name) | $($_.Path)" } } else { '  [WARN] No WinRM backups saved yet.' })
        }
        'Scraper' {
            $sortedScr = @($State.Scraper | Sort-Object @{ Expression = { switch ($_.Severity) { 'HIGH' { 0 } 'WARN' { 1 } default { 2 } } } }, Category, Name)
            @('--- Scraping Findings ([S] Run Hotspot Scan) ---') +
            @(if ($sortedScr.Count) {
                $sortedScr | ForEach-Object {
                    "  [{0,-6}] [{1,-21}] {2} | {3}" -f $_.Severity, $_.Category, $_.Name, $_.Path
                }
            } else {
                '  No findings collected yet.'
            })
        }
        'Tools' {
            @('--- Competition Tools (Select tool + Enter / [I] to install) ---') +
            @($State.Tools | ForEach-Object {
                "  [$(if($_.Installed){'OK     '}else{'MISSING'})] $($_.Tool.PadRight(32)) ($($_.Method)) - $($_.Details)"
            }) + @(
                ''
                '  Note: WinGet and Malwarebytes launch the full shed-installs.ps1 helper.'
                ''
                '--- Fallback Scripts (shed-scripts) ---'
            ) + @($State.Fallbacks | ForEach-Object {
                "  $($_.Name.PadRight(20)) : $(if ($_.Exists) { "READY ($($_.Bytes) bytes)" } else { 'MISSING' })"
            })
        }
        'Firewall' {
            $fv = $State.FirewallView
            $fwBackups = @($State.Backups | Where-Object Kind -EQ 'Firewall')
            $sortedRules = @($fv.Rows | Sort-Object @{ Expression = {
                if ($_.Flag -in @('SCORED_BLOCK', 'BLOCKS_SCORED')) { 0 }
                elseif ($_.Flag -eq 'SCOPE_CONFLICT') { 1 }
                else { 2 }
            } }, DisplayName)
            @('--- Profiles ---') +
            @($fv.Profiles | ForEach-Object {
                $pTag = if ($_.Enabled -and $_.DefaultInbound -eq 'Block') { 'OK  ' } else { 'FAIL' }
                "  [$pTag] $($_.Name.PadRight(8)) : Enabled=$($_.Enabled) | In=$($_.DefaultInbound) | Out=$($_.DefaultOutbound)"
            }) +
            @("  [$(if ($fv.ScoredBlocks.Count -gt 0) { 'FAIL' } elseif ($fv.ScopeConflicts.Count -gt 0) { 'WARN' } else { 'OK  ' })] Summary  : $($fv.ScopeConflicts.Count) scope conflicts | $($fv.ScoredBlocks.Count) scored blocks | $($fv.EditableLegacy.Count) editable legacy") +
            @('', '--- Firewall Backups ([F] Restore Latest .wfw) ---') +
            @(if ($fwBackups.Count) { $fwBackups | Select-Object -First 5 | ForEach-Object { "  [OK  ] $($_.Name) | $($_.Path)" } } else { '  [WARN] No .wfw backups saved yet.' }) +
            @('', '--- Active Rules (Issues First) ---') +
            @($sortedRules | ForEach-Object {
                $rTag = if ($_.Flag -in @('SCORED_BLOCK', 'BLOCKS_SCORED')) { '[FAIL] ' }
                        elseif ($_.Flag -eq 'SCOPE_CONFLICT') { '[WARN] ' }
                        else { '' }
                $flagText = if ($_.Flag) { " [$($_.Flag)]" } else { '' }
                "  $rTag$($_.Action.PadRight(5)) | $($_.Direction.PadRight(8)) | $($_.Category.PadRight(16)) | Port=$(([string]$_.LocalPort).PadRight(9)) | $($_.DisplayName)$flagText"
            })
        }
        'Net & Queries' {
            $hp = $State.HostProfile
            $netMon = @($State.MonitorRows | Where-Object { $_.Section -in @('Network', 'Connections', 'Connectivity', 'Dns', 'Events') })
            @(
                '--- Interface & DNS Client ---'
                "  IPv4       : $($hp.IPv4Addresses -join ', ') | GW: $($hp.Gateways -join ', ')"
                "  DNS Client : $($hp.DnsServers -join ', ') | Hosts overrides: $($State.HostsOverrides.Count)"
                ''
                '--- Listening TCP Ports ---'
            ) + @($hp.ListeningPorts | ForEach-Object { "  $($_.LocalAddress):$($_.LocalPort)  ($($_.Process))" }) + @(
                ''
                "--- Active Non-Loopback Connections ($($hp.ConnectionsCount)) ---"
            ) + @($hp.ActiveConnections | ForEach-Object { "  :$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort) ($($_.Process))" }) + @(
                ''
                '--- Live AD / DNS / Network Queries & Events ---'
            ) + @(if ($netMon.Count) { $netMon | ForEach-Object { "  [$($_.Status)] [$($_.Section)] $($_.Name) : $($_.Summary)" } } else { '  Waiting for background collectors...' })
        }
        'Logs & Audit' {
            $apOk = @($State.AuditPolicy | Where-Object Compliant).Count
            $evLogs = @($State.Scraper | Where-Object Category -EQ 'EventLogConfiguration')
            @(
                '--- Logging Summary ---'
                "  [$(if ($State.AuditPolicy.Count -gt 0 -and $apOk -lt $State.AuditPolicy.Count) { 'WARN' } else { 'OK  ' })] AuditPol Compliance : $apOk / $($State.AuditPolicy.Count) ([A] Fix AuditPol & PS Logging)"
                "  [$(if ($State.Dns -and $State.Dns.Logging -and $State.Dns.Logging.Queries -and $State.Dns.Logging.AnalyticalLogEnabled) { 'OK  ' } else { 'WARN' })] DNS Logging         : $(if ($State.Dns -and $State.Dns.Logging) { "Level=$($State.Dns.Logging.EventLogLevel) Queries=$($State.Dns.Logging.Queries) Analytical=$($State.Dns.Logging.AnalyticalLogEnabled) ([L] Enable)" } else { 'Unavailable / Not installed' })"
                ''
                '--- Audit Policy Subcategories ---'
            ) + @($State.AuditPolicy | ForEach-Object {
                $mark = if ($_.Compliant) { 'OK ' } else { 'GAP' }
                "  [$mark] $($_.Subcategory.PadRight(28)) : $($_.Setting)"
            }) + @(
                ''
                '--- Event Log Configurations ---'
            ) + @(if ($evLogs.Count) { $evLogs | ForEach-Object { "  [$($_.Severity)] $($_.Name) | $($_.Details)" } } else { '  No event log entries collected.' }) + @(
                ''
                '--- Live Activity Log ---'
            ) + @(if ($State.MonitorActivity.Count) { $State.MonitorActivity | Select-Object -First 30 | ForEach-Object { "  $($_.Time) [$($_.Severity.PadRight(4))] $($_.Category): $($_.Summary)" } } else { '  No monitor changes detected yet.' })
        }
        'Backups & Actions' {
            $bkGroups = @('AD', 'DNS', 'WinRM', 'Firewall', 'Other')
            $bkCount = @($State.Backups).Count
            $lines = @(
                '--- Overview ---'
                "  [$(if ($bkCount -gt 0) { 'OK  ' } else { 'WARN' })] Total Backups : $bkCount | Workspace: $($script:Workspace.BackupsDirectory)"
                '  Hotkeys       : [D] DNS Backup | [Z] DNS Restore | [B] WinRM Backup | [F] FW Restore Latest .wfw'
                '  Other Targets : GPO / ntdsutil / Registry / IIS (AD CS Web) can be saved as manual snapshots under backups\.'
                ''
                '--- Saved Backups ---'
            )
            if (@($State.Backups).Count) {
                $firstBkGrp = $true
                foreach ($k in $bkGroups) {
                    $items = @($State.Backups | Where-Object Kind -EQ $k)
                    if (-not $items.Count) { continue }
                    if (-not $firstBkGrp) { $lines += '' }
                    $firstBkGrp = $false
                    $lines += "  [$k] ($($items.Count))"
                    $lines += @($items | ForEach-Object { "    $($_.Name) | $($_.Path)" })
                }
            } else {
                $lines += '  No backups saved yet.'
            }
            $lines += @('', '--- Recent Action History (actions.jsonl) ---')
            if (@($State.RecentActions).Count) {
                $lines += @($State.RecentActions | Select-Object -First 25 | ForEach-Object {
                    "  $($_.TimeUtc) [$($_.Status)] $($_.Kind)"
                })
            } else {
                $lines += '  No actions logged yet.'
            }
            $lines
        }
    }
}

function Start-PaladwinConsoleFallback {
    param($SessionContext, $InitialState, $MonitorState)
    $sections = $script:SectionNames
    $shortNav = $script:ShortNav
    $idx = 0
    $scroll = 0
    $statusNote = if ($script:GuiLoadError) { "Console UI ($($script:GuiLoadError))" } else { 'Ready.' }
    $state = $InitialState
    $dirty = $true
    $lastPollUi = [DateTimeOffset]::UtcNow
    $lastWinW = -1
    $lastWinH = -1
    try {
        $lastWinW = [Console]::WindowWidth
        $lastWinH = [Console]::WindowHeight
    } catch {}

    $getMonSig = {
        param($s)
        $rSig = ($s.MonitorRows | ForEach-Object { "$($_.Key)=$($_.Status):$($_.Summary)" }) -join '|'
        $aSig = ($s.MonitorActivity | Select-Object -First 5 | ForEach-Object { "$($_.Time)$($_.Severity)$($_.Summary)" }) -join '|'
        "$($s.MonitorActivity.Count)#$rSig#$aSig"
    }
    $lastMonSig = & $getMonSig $state

    while ($true) {
        try {
            $currWinW = [Console]::WindowWidth
            $currWinH = [Console]::WindowHeight
            if ($currWinW -ne $lastWinW -or $currWinH -ne $lastWinH) {
                $lastWinW = $currWinW
                $lastWinH = $currWinH
                $dirty = $true
            }
        } catch {}

        if (([DateTimeOffset]::UtcNow - $lastPollUi).TotalMilliseconds -ge 1500) {
            Update-MonitorState -State $MonitorState
            Update-PaladwinStateMonitorOnly -State $state -MonitorState $MonitorState
            $lastPollUi = [DateTimeOffset]::UtcNow
            $currMonSig = & $getMonSig $state
            if ($currMonSig -cne $lastMonSig) {
                $lastMonSig = $currMonSig
                if ($idx -in @(0, 1, 2, 3, 5, 9, 10)) { $dirty = $true }
            }
        }

        if ($dirty) {
            $dirty = $false
            $w = 108; $h = 32
            try {
                $w = [Math]::Max(80, [Console]::WindowWidth - 1)
                $h = [Math]::Max(24, [Console]::WindowHeight - 1)
                [Console]::BackgroundColor = [ConsoleColor]::Black
                [Console]::ForegroundColor = [ConsoleColor]::White
                Clear-Host
            } catch {}

            $extraHeaderH = 0
            if ($h -ge 28) {
                $bW = [int](($script:PaladwinBanner | Measure-Object -Property Length -Maximum).Maximum)
                $mLines = @(
                    "Host : $($state.HostProfile.HostName)"
                    "Role : $($state.HostProfile.Profile)"
                    "CIDR : $($SessionContext.InternalCidr)"
                )
                $mW = [int](($mLines | Measure-Object -Property Length -Maximum).Maximum)
                $gap = 3
                $totalW = $bW + $gap + $mW
                $padLeft = [Math]::Max(0, [Math]::Floor(($w - $totalW) / 2))
                $padStr = ' ' * $padLeft
                for ($bi = 0; $bi -lt $script:PaladwinBanner.Count; $bi++) {
                    $leftPart = $script:PaladwinBanner[$bi].PadRight($bW)
                    $rightPart = if ($bi -ge 1 -and ($bi - 1) -lt $mLines.Count) { (' ' * $gap) + $mLines[$bi - 1] } else { '' }
                    Write-Host (Format-BoxText ($padStr + $leftPart + $rightPart) $w) -ForegroundColor DarkYellow
                }
                # Replaces the old single-line header row (net +3 lines vs compact mode).
                $extraHeaderH = $script:PaladwinBanner.Count - 1
            } else {
                $hdr = " PALADWIN | $($state.HostProfile.HostName) ($($state.HostProfile.Profile)) | CIDR $($SessionContext.InternalCidr) | Updated $($state.CollectedUtc.Substring(11,8))Z "
                Write-Host (Format-BoxText $hdr $w) -ForegroundColor DarkYellow
            }
            $fbAlerts = Get-ScoredServiceAlerts -State $state
            if ($fbAlerts.AnyDown) {
                Write-Host (Format-BoxText " *** [FAIL] $($fbAlerts.BannerText) *** " $w) -ForegroundColor White -BackgroundColor Red
            }
            $navBar = for ($i = 0; $i -lt $shortNav.Count; $i++) {
                if ($i -eq $idx) { "[$($shortNav[$i])*]" } else { " $($shortNav[$i]) " }
            }
            Write-Host (Format-BoxText ($navBar -join ' ') $w) -ForegroundColor DarkYellow

            if ($idx -eq 0) {
                $colW = [Math]::Floor(($w - 2) / 2)
                $ad = $state.AdInfo
                $boxAd = New-BoxLines 'AD & DNS' @(
                    $(if ($ad.Available) { "AD  : $($ad.Services.Count) DS/CS svcs | Web=$($ad.AdcsWeb)" } else { "AD  : $($ad.Note)" })
                    $(if ($state.Dns) { "DNS : $($state.Dns.Zones.Count) zones | Probes $(@($state.DnsProbes | Where-Object Passed).Count)/$($state.DnsProbes.Count) PASS" } else { 'DNS : Not installed' })
                    "Net : $($state.HostProfile.ListeningPorts.Count) listen | $($state.HostProfile.ConnectionsCount) est."
                ) $colW 3
                $fv = $state.FirewallView
                $apOk = @($state.AuditPolicy | Where-Object Compliant).Count
                $boxFw = New-BoxLines 'FW, WinRM & Audit' @(
                    "FW    : $($fv.ScopeConflicts.Count) conflicts | $($fv.ScoredBlocks.Count) blk"
                    "WinRM : $($state.WinRm.ServiceStatus) | CBT=$($state.WinRm.CbtHardeningLevel)"
                    "Audit : $apOk/$($state.AuditPolicy.Count) OK | Bkup: $(@($state.Backups).Count)"
                ) $colW 3
                foreach ($line in (Merge-BoxColumns $boxAd $boxFw)) { Write-Host $line -ForegroundColor DarkYellow }

                $cards = @(Get-HomeCardData -State $state)
                for ($ci = 0; $ci -lt $cards.Count; $ci += 2) {
                    $lc = $cards[$ci]
                    $rc = $cards[$ci + 1]
                    $boxL = New-BoxLines $lc.Title $lc.Lines $colW 3
                    $boxR = New-BoxLines $rc.Title $rc.Lines $colW 3
                    $rowColor = if ($lc.Tone -eq 'Fail' -or $rc.Tone -eq 'Fail') { [ConsoleColor]::Red }
                                elseif ($lc.Tone -eq 'Warn' -or $rc.Tone -eq 'Warn') { [ConsoleColor]::Yellow }
                                else { [ConsoleColor]::White }
                    foreach ($line in (Merge-BoxColumns $boxL $boxR)) { Write-Host $line -ForegroundColor $rowColor }
                }

                $actH = $h - 21 - $extraHeaderH
                if ($actH -ge 4) {
                    $actLines = @(Get-HomeActivityLines -State $state -Limit $actH)
                    $boxAct = New-BoxLines 'Recent Events & Activity' $actLines $w $actH
                    foreach ($line in $boxAct) { Write-PaladwinConsoleLine $line }
                }
            } else {
                $allLines = @(Get-SectionLines -State $state -Section $sections[$idx])
                $bodyH = [Math]::Max(8, $h - 7 - $extraHeaderH)
                $maxScroll = [Math]::Max(0, $allLines.Count - $bodyH)
                if ($scroll -gt $maxScroll) { $scroll = $maxScroll }
                $slice = @($allLines | Select-Object -Skip $scroll -First $bodyH)
                $title = "$($sections[$idx]) ($($scroll+1)-$([Math]::Min($allLines.Count, $scroll+$bodyH))/$($allLines.Count))"
                foreach ($line in (New-BoxLines $title $slice $w $bodyH)) {
                    Write-PaladwinConsoleLine $line
                }
            }

            Write-Host (Format-BoxText "Status: $statusNote" $w) -ForegroundColor DarkYellow
            Write-Host (Format-BoxText 'Keys: [1-9,0,-,=]/Tab View | [j/k/Arrows] Scroll | [I] Install Tool | [R] Refresh | [D/Z] DNS Bkup/Res | [B] WinRM Bkup | [F] FW Res | [S] Scrape | [A] AuditPol | [L] DNS Log | [E] Export | [Q] Quit' $w) -ForegroundColor DarkYellow
        }

        if (-not [Console]::KeyAvailable) {
            Start-Sleep -Milliseconds 100
            continue
        }

        $key = [Console]::ReadKey($true)
        $statusNote = ''
        $dirty = $true
        if ($key.Key -eq [ConsoleKey]::Tab -or $key.Key -eq [ConsoleKey]::RightArrow) { $idx = ($idx + 1) % $sections.Count; $scroll = 0; continue }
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
            '0' { $idx = 9; $scroll = 0 }
            '-' { $idx = 10; $scroll = 0 }
            '=' { $idx = 11; $scroll = 0 }
            { $_ -in 'i', 'I' } {
                $toolChoices = @($state.Tools)
                if ($toolChoices.Count) {
                    Write-Host "`nSelect tool to install:" -ForegroundColor Cyan
                    for ($ti = 0; $ti -lt $toolChoices.Count; $ti++) {
                        $mark = if ($toolChoices[$ti].Installed) { 'OK' } else { 'MISSING' }
                        Write-Host ("  [{0}] {1} ({2})" -f ($ti + 1), $toolChoices[$ti].Tool, $mark)
                    }
                    $pick = (Read-Host 'Enter number (blank cancels)').Trim()
                    $pickNum = 0
                    if ([int]::TryParse($pick, [ref]$pickNum) -and $pickNum -ge 1 -and $pickNum -le $toolChoices.Count) {
                        $selTool = $toolChoices[$pickNum - 1].Tool
                        try {
                            Write-Host "Installing $selTool..." -ForegroundColor Yellow
                            $res = Invoke-PaladwinToolInstall -ToolName $selTool
                            $state.Tools = @(Get-ToolInstallStatus -InstallDir $script:Workspace.BaseDirectory)
                            $statusNote = "Installed/ran $selTool."
                        } catch { $statusNote = "Install $selTool failed: $($_.Exception.Message)" }
                    } else { $statusNote = 'Tool install cancelled.' }
                }
            }
            { $_ -in 'r', 'R' } {
                Write-Host 'Refreshing full host inventory...' -ForegroundColor Yellow
                Update-MonitorState -State $MonitorState
                $state = Get-PaladwinState -SessionContext $SessionContext -MonitorState $MonitorState
                $statusNote = 'Full inventory refreshed.'
            }
            { $_ -in 'b', 'B' } {
                try { $res = Backup-WinRmConfiguration -BackupRoot $script:Workspace.BackupsDirectory; $state.Backups = @(Get-PaladwinBackups -BackupsDirectory $script:Workspace.BackupsDirectory); $statusNote = "WinRM backup saved: $($res.Directory)" }
                catch { $statusNote = "WinRM backup failed: $($_.Exception.Message)" }
            }
            { $_ -in 's', 'S' } {
                try {
                    Write-Host 'Running Hotspot scraper scan...' -ForegroundColor Yellow
                    $res = Invoke-ScraperCollection -ScanScope Hotspots -ReportDirectory (Join-Path $script:Workspace.LogsDirectory ("scrape-" + (Get-Date -Format 'yyyyMMdd-HHmmss')))
                    $state.Scraper = @($res.Findings)
                    $statusNote = "Scraper finished: $($res.Findings.Count) findings."
                } catch { $statusNote = "Scraper failed: $($_.Exception.Message)" }
            }
            { $_ -in 'f', 'F' } {
                $latestFw = $state.Backups | Where-Object Kind -EQ 'Firewall' | Select-Object -First 1
                if ($latestFw) {
                    try { $null = Restore-FirewallPolicyBackup -BackupPath $latestFw.Path -ActionsFile $script:Workspace.ActionsFile; $statusNote = "Firewall restored from $($latestFw.Name)" }
                    catch { $statusNote = "FW restore failed: $($_.Exception.Message)" }
                } else { $statusNote = 'No .wfw backup found.' }
            }
            { $_ -in 'd', 'D' } {
                try { $res = Backup-DnsConfiguration -BackupRoot $script:Workspace.BackupsDirectory; $state.Backups = @(Get-PaladwinBackups -BackupsDirectory $script:Workspace.BackupsDirectory); $statusNote = "DNS backup saved: $($res.Directory)" }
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
            { $_ -in 'l', 'L' } {
                try { $res = Set-DnsLoggingBaseline -LogDirectory (Join-Path $script:Workspace.LogsDirectory 'dns-debug') -ActionsFile $script:Workspace.ActionsFile; $statusNote = "DNS logging active: $($res.LogFilePath)" }
                catch { $statusNote = "DNS logging failed: $($_.Exception.Message)" }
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
        $sections = $script:SectionNames
        $script:CurrentState = $InitialState

        $window = [Terminal.Gui.Views.Window]::new()
        $window.Title = ''
        $window.X = 0; $window.Y = 0
        $window.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $window.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        # Remove outer window border/title line since the banner and Host/Role/CIDR occupy the top rows.
        try {
            $lineStyleType = ('Terminal.Gui.Drawing.LineStyle' -as [type]) ?? ('Terminal.Gui.ViewBase.LineStyle' -as [type]) ?? ('Terminal.Gui.LineStyle' -as [type])
            if ($lineStyleType) {
                $noneStyle = [Enum]::Parse($lineStyleType, 'None')
                if ($window.PSObject.Properties['BorderStyle']) {
                    $window.BorderStyle = $noneStyle
                }
                if ($window.PSObject.Properties['Border'] -and $window.Border) {
                    if ($window.Border.PSObject.Properties['LineStyle']) {
                        $window.Border.LineStyle = $noneStyle
                    } elseif ($window.Border.PSObject.Properties['BorderStyle']) {
                        $window.Border.BorderStyle = $noneStyle
                    }
                }
            }
            $thickType = ('Terminal.Gui.Drawing.Thickness' -as [type]) ?? ('Terminal.Gui.ViewBase.Thickness' -as [type]) ?? ('Terminal.Gui.Thickness' -as [type])
            if ($thickType -and $window.PSObject.Properties['Border'] -and $window.Border -and $window.Border.PSObject.Properties['Thickness']) {
                $window.Border.Thickness = $thickType::new(0)
            }
        } catch {}

        # Sync driver screen size with the actual console window (startup + live resize polling for Windows conhost).
        $winCols = 0; $winRows = 0
        $script:LastTuiCols = -1
        $script:LastTuiRows = -1
        $resizeTimerToken = $null
        $syncScreenSize = {
            param([switch]$Force)
            try {
                $cols = [Console]::WindowWidth
                $rows = [Console]::WindowHeight
                if ($cols -le 0 -or $rows -le 0) { return }
                if (-not $Force -and $cols -eq $script:LastTuiCols -and $rows -eq $script:LastTuiRows) { return }
                $script:LastTuiCols = $cols
                $script:LastTuiRows = $rows
                $script:CurrentWinCols = $cols
                $script:CurrentWinRows = $rows

                if ($app.Driver) {
                    if ($app.Driver.PSObject.Methods['SetScreenSize']) {
                        $app.Driver.SetScreenSize($cols, $rows)
                    } elseif ($app.PSObject.Properties['Screen']) {
                        $rectType = 'System.Drawing.Rectangle' -as [type]
                        if ($rectType) { $app.Screen = $rectType::new(0, 0, $cols, $rows) }
                    }
                    if ($app.Driver.PSObject.Methods['ClearContents']) { $app.Driver.ClearContents() }
                    elseif ($app.Driver.PSObject.Methods['Refresh']) { $app.Driver.Refresh() }
                }
                if ($window.PSObject.Methods['SetNeedsLayout']) { $window.SetNeedsLayout() }
                if ($window.PSObject.Methods['SetNeedsDraw']) { $window.SetNeedsDraw() }
                if ($app.PSObject.Methods['LayoutAndDraw']) { $app.LayoutAndDraw() }
            } catch {}
        }
        & $syncScreenSize -Force
        $winCols = if ($script:LastTuiCols -gt 0) { $script:LastTuiCols } else { 0 }
        $winRows = if ($script:LastTuiRows -gt 0) { $script:LastTuiRows } else { 0 }

        # Replace Unicode button bracket/shadow glyphs with ASCII so Windows Server conhost never shows [?] boxes.
        try {
            $glyphType = ('Terminal.Gui.Configuration.Glyphs' -as [type]) ?? ('Terminal.Gui.Drawing.Glyphs' -as [type])
            if ($glyphType) {
                $runeType = 'System.Text.Rune' -as [type]
                $setGlyph = {
                    param([string]$Prop, [string]$Ch)
                    $p = $glyphType.GetProperty($Prop)
                    if ($p -and $p.CanWrite) {
                        if ($runeType -and $p.PropertyType -eq $runeType) {
                            $p.SetValue($null, $runeType::new([int][char]$Ch))
                        } elseif ($p.PropertyType -eq [char]) {
                            $p.SetValue($null, [char]$Ch)
                        } elseif ($p.PropertyType -eq [string]) {
                            $p.SetValue($null, $Ch)
                        }
                    }
                }
                & $setGlyph 'LeftBracket' '['
                & $setGlyph 'RightBracket' ']'
                & $setGlyph 'LeftDefaultIndicator' ' '
                & $setGlyph 'RightDefaultIndicator' ' '
            }
        } catch {}

        $bannerWidth = [int](($script:PaladwinBanner | Measure-Object -Property Length -Maximum).Maximum)
        $bannerGap = 3
        $initMetaLines = @(
            "Host : $($script:CurrentState.HostProfile.HostName)"
            "Role : $($SessionContext.Profile)"
            "CIDR : $($SessionContext.InternalCidr)"
        )
        $initMetaWidth = [int](($initMetaLines | Measure-Object -Property Length -Maximum).Maximum)

        $bannerFrame = [Terminal.Gui.ViewBase.View]::new()
        $bannerFrame.X = 0; $bannerFrame.Y = 0
        $bannerFrame.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $bannerFrame.Height = 4
        $bannerFrame.CanFocus = $false

        $bannerGroup = [Terminal.Gui.ViewBase.View]::new()
        $bannerGroup.X = [Terminal.Gui.ViewBase.Pos]::Center()
        $bannerGroup.Y = 0
        $bannerGroup.Width = $bannerWidth + $bannerGap + $initMetaWidth
        $bannerGroup.Height = 4
        $bannerGroup.CanFocus = $false

        $bannerLabel = [Terminal.Gui.Views.Label]::new()
        $bannerLabel.X = 0; $bannerLabel.Y = 0
        $bannerLabel.Width = $bannerWidth; $bannerLabel.Height = 4
        $bannerLabel.CanFocus = $false
        $bannerLabel.Text = ($script:PaladwinBanner -join "`n")

        # Y=1 vertically centers the 3 metadata lines against the 3 main rows of the 4-line ASCII banner.
        $bannerMeta = [Terminal.Gui.Views.Label]::new()
        $bannerMeta.X = $bannerWidth + $bannerGap; $bannerMeta.Y = 1
        $bannerMeta.Width = $initMetaWidth; $bannerMeta.Height = 3
        $bannerMeta.CanFocus = $false
        $bannerMeta.Text = ($initMetaLines -join "`n")
        $null = $bannerGroup.Add($bannerLabel, $bannerMeta)
        $null = $bannerFrame.Add($bannerGroup)

        $updateBannerLayout = {
            param([string[]]$MetaLines)
            $maxMeta = [int](($MetaLines | Measure-Object -Property Length -Maximum).Maximum)
            if ($maxMeta -lt 1) { $maxMeta = 1 }
            $maxTotal = if ($script:LastTuiCols -gt 0) { $script:LastTuiCols } else { 120 }
            $fitMeta = [Math]::Min($maxMeta, [Math]::Max(16, $maxTotal - $bannerWidth - $bannerGap))
            $bannerMeta.Width = $fitMeta
            $bannerMeta.Text = ($MetaLines -join "`n")
            $bannerGroup.Width = $bannerWidth + $bannerGap + $fitMeta
            if ($bannerFrame.PSObject.Methods['SetNeedsLayout']) { $bannerFrame.SetNeedsLayout() }
        }

        $navFrame = [Terminal.Gui.Views.FrameView]::new()
        $navFrame.Title = 'Sections'
        $navFrame.X = 0; $navFrame.Y = 4; $navFrame.Width = 26
        $navFrame.Height = [Terminal.Gui.ViewBase.Dim]::Fill(3)

        $navList = [Terminal.Gui.Views.ListView]::new()
        $navList.X = 0; $navList.Y = 0
        $navList.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $navList.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $navList.Source = [Terminal.Gui.Views.ListWrapper[string]]::new([string[]]$sections)
        $null = $navFrame.Add($navList)

        $topRow = [Terminal.Gui.ViewBase.View]::new()
        $topRow.X = 26; $topRow.Y = 4
        $topRow.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $topRow.Height = 7

        $topLeft = [Terminal.Gui.Views.FrameView]::new()
        $topLeft.Title = 'AD & DNS'
        $topLeft.X = 0; $topLeft.Y = 0
        $topLeft.Width = [Terminal.Gui.ViewBase.Dim]::Percent(50)
        $topLeft.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $topLeft.CanFocus = $false
        $topLeftText = [Terminal.Gui.Views.Label]::new()
        $topLeftText.CanFocus = $false; $topLeftText.X = 0; $topLeftText.Y = 0
        $topLeftText.Width = [Terminal.Gui.ViewBase.Dim]::Fill(); $topLeftText.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $null = $topLeft.Add($topLeftText)

        $topRight = [Terminal.Gui.Views.FrameView]::new()
        $topRight.Title = 'FW, WinRM & Audit'
        $topRight.X = [Terminal.Gui.ViewBase.Pos]::Right($topLeft); $topRight.Y = 0
        $topRight.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $topRight.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $topRight.CanFocus = $false
        $topRightText = [Terminal.Gui.Views.Label]::new()
        $topRightText.CanFocus = $false; $topRightText.X = 0; $topRightText.Y = 0
        $topRightText.Width = [Terminal.Gui.ViewBase.Dim]::Fill(); $topRightText.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $null = $topRight.Add($topRightText)
        $null = $topRow.Add($topLeft, $topRight)

        $homeGrid = [Terminal.Gui.ViewBase.View]::new()
        $homeGrid.X = 26; $homeGrid.Y = 11
        $homeGrid.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $homeGrid.Height = [Terminal.Gui.ViewBase.Dim]::Fill(3)
        $homeGrid.CanFocus = $false

        $homeCardFrames = @()
        $homeCardLabels = @()
        $homeCardRows = @()
        # 2x2 grid for remaining modules (Accounts & Groups, Hardening, Scraper & Tools, Net & Backups) — no dupes of top cards.
        for ($ri = 0; $ri -lt 2; $ri++) {
            $rowView = [Terminal.Gui.ViewBase.View]::new()
            $rowView.X = 0
            $rowView.Y = if ($ri -eq 0) { 0 } else { [Terminal.Gui.ViewBase.Pos]::Bottom($homeCardRows[$ri - 1]) }
            $rowView.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
            $rowView.Height = 5
            $rowView.CanFocus = $false
            $homeCardRows += $rowView

            $leftCard = [Terminal.Gui.Views.FrameView]::new()
            $leftCard.X = 0; $leftCard.Y = 0
            $leftCard.Width = [Terminal.Gui.ViewBase.Dim]::Percent(50)
            $leftCard.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
            $leftCard.CanFocus = $false
            $leftLbl = [Terminal.Gui.Views.Label]::new()
            $leftLbl.X = 0; $leftLbl.Y = 0
            $leftLbl.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
            $leftLbl.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
            $leftLbl.CanFocus = $false
            $null = $leftCard.Add($leftLbl)

            $rightCard = [Terminal.Gui.Views.FrameView]::new()
            $rightCard.X = [Terminal.Gui.ViewBase.Pos]::Right($leftCard); $rightCard.Y = 0
            $rightCard.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
            $rightCard.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
            $rightCard.CanFocus = $false
            $rightLbl = [Terminal.Gui.Views.Label]::new()
            $rightLbl.X = 0; $rightLbl.Y = 0
            $rightLbl.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
            $rightLbl.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
            $rightLbl.CanFocus = $false
            $null = $rightCard.Add($rightLbl)

            $null = $rowView.Add($leftCard, $rightCard)
            $null = $homeGrid.Add($rowView)
            $homeCardFrames += @($leftCard, $rightCard)
            $homeCardLabels += @($leftLbl, $rightLbl)
        }

        $homeActFrame = [Terminal.Gui.Views.FrameView]::new()
        $homeActFrame.Title = 'Recent Events & Activity'
        $homeActFrame.X = 0
        $homeActFrame.Y = [Terminal.Gui.ViewBase.Pos]::Bottom($homeCardRows[1])
        $homeActFrame.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $homeActFrame.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $homeActFrame.CanFocus = $false
        $homeActLabel = [Terminal.Gui.Views.Label]::new()
        $homeActLabel.X = 0; $homeActLabel.Y = 0
        $homeActLabel.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $homeActLabel.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $homeActLabel.CanFocus = $false
        $null = $homeActFrame.Add($homeActLabel)
        $null = $homeGrid.Add($homeActFrame)

        $secCardFrame = [Terminal.Gui.Views.FrameView]::new()
        $secCardFrame.Title = 'Summary'
        $secCardFrame.X = 26; $secCardFrame.Y = 11
        $secCardFrame.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $secCardFrame.Height = 4
        $secCardFrame.CanFocus = $false
        $secCardLabel = [Terminal.Gui.Views.Label]::new()
        $secCardLabel.X = 0; $secCardLabel.Y = 0
        $secCardLabel.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $secCardLabel.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        $secCardLabel.CanFocus = $false
        $null = $secCardFrame.Add($secCardLabel)

        $listBox = [Terminal.Gui.Views.FrameView]::new()
        $listBox.Title = 'Items'
        $listBox.X = 26; $listBox.Y = 15
        $listBox.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $listBox.Height = [Terminal.Gui.ViewBase.Dim]::Fill(3)

        $tableType = 'Terminal.Gui.Views.TableView' -as [type]
        $dtSourceType = 'Terminal.Gui.Views.DataTableSource' -as [type]
        $useTableView = $false
        $itemList = $null
        if ($tableType -and $dtSourceType) {
            try {
                $tv = $tableType::new()
                $tv.X = 0; $tv.Y = 0
                $tv.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
                $tv.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
                if ($tv.PSObject.Properties['FullRowSelect']) { $tv.FullRowSelect = $true }
                if ($tv.PSObject.Properties['Style'] -and $tv.Style) {
                    $st = $tv.Style
                    foreach ($boolOff in @('ShowHeaders', 'AlwaysShowHeaders', 'ShowVerticalHeaderLines', 'ShowVerticalCellLines', 'ShowHorizontalHeaderUnderline', 'ShowHorizontalScrollIndicators')) {
                        if ($st.PSObject.Properties[$boolOff]) { $st.$boolOff = $false }
                    }
                    if ($st.PSObject.Properties['ExpandLastColumn']) { $st.ExpandLastColumn = $true }
                }
                if ($tv.PSObject.Properties['Table']) {
                    $itemList = $tv
                    $useTableView = $true
                }
            } catch {
                $useTableView = $false
            }
        }
        if (-not $useTableView) {
            $itemList = [Terminal.Gui.Views.ListView]::new()
            $itemList.X = 0; $itemList.Y = 0
            $itemList.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
            $itemList.Height = [Terminal.Gui.ViewBase.Dim]::Fill()
        }
        $script:TrackedTableRow = 0
        $getItemRow = {
            if (-not $useTableView) {
                return $(if ($null -eq $itemList.SelectedItem) { -1 } else { [int]$itemList.SelectedItem })
            }
            $pSelRow = $itemList.PSObject.Properties['SelectedRow']
            if ($pSelRow) { return [int]$pSelRow.Value }
            $pSelItem = $itemList.PSObject.Properties['SelectedItem']
            if ($pSelItem) { return [int]$pSelItem.Value }
            foreach ($propName in @('SelectedCell', 'Value')) {
                $pCell = $itemList.PSObject.Properties[$propName]
                if ($pCell -and $null -ne $pCell.Value -and $pCell.Value.PSObject.Properties['Y']) {
                    return [int]$pCell.Value.Y
                }
            }
            return [int]$script:TrackedTableRow
        }
        $setItemRow = {
            param([int]$RowIndex)
            if ($RowIndex -lt 0) { $RowIndex = 0 }
            if (-not $useTableView) {
                $itemList.SelectedItem = $RowIndex
                return
            }
            $pSelRow = $itemList.PSObject.Properties['SelectedRow']
            if ($pSelRow -and $pSelRow.IsSettable) { $pSelRow.Value = $RowIndex; return }
            $pSelItem = $itemList.PSObject.Properties['SelectedItem']
            if ($pSelItem -and $pSelItem.IsSettable) { $pSelItem.Value = $RowIndex; return }
            if ($itemList.PSObject.Methods['SetSelection']) {
                try { $null = $itemList.SetSelection(0, $RowIndex, $false); return } catch {}
                try { $null = $itemList.SetSelection(0, $RowIndex); return } catch {}
            }
            $ptType = 'System.Drawing.Point' -as [type]
            if ($ptType) {
                foreach ($propName in @('SelectedCell', 'Value')) {
                    $pCell = $itemList.PSObject.Properties[$propName]
                    if ($pCell -and $pCell.IsSettable) {
                        try { $pCell.Value = $ptType::new(0, $RowIndex); return } catch {}
                    }
                }
            }
        }
        $getItemCount = {
            if ($useTableView) {
                $tbl = if ($itemList.PSObject.Properties['Table']) { $itemList.Table } else { $null }
                if ($null -eq $tbl) { return 0 }
                $rowsProp = $tbl.PSObject.Properties['Rows']
                if ($rowsProp -and $rowsProp.Value -is [int]) { return [int]$rowsProp.Value }
                if ($rowsProp -and $null -ne $rowsProp.Value -and $rowsProp.Value.PSObject.Properties['Count']) { return [int]$rowsProp.Value.Count }
                return 0
            }
            if ($itemList.Source) { return [int]$itemList.Source.Count }
            return 0
        }
        $null = $listBox.Add($itemList)

        $statusLabel = [Terminal.Gui.Views.Label]::new()
        $statusLabel.X = 0; $statusLabel.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(3)
        $statusLabel.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $statusLabel.Text = ''

        # Hotkey labels aligned directly above each button ([ Refresh ]..[ Actions ]).
        $hotkeyLabel = [Terminal.Gui.Views.Label]::new()
        $hotkeyLabel.X = 0; $hotkeyLabel.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(2)
        $hotkeyLabel.Width = [Terminal.Gui.ViewBase.Dim]::Fill()
        $hotkeyLabel.CanFocus = $false
        $hotkeyBuf = (' ' * 95).ToCharArray()
        foreach ($hk in @(
            @{ Col = 4;  Text = 'F5' }
            @{ Col = 14; Text = 'F6' }
            @{ Col = 23; Text = 'F7' }
            @{ Col = 31; Text = 'F8' }
            @{ Col = 42; Text = 'F9' }
            @{ Col = 54; Text = 'F10' }
            @{ Col = 65; Text = 'F11' }
            @{ Col = 75; Text = 'F12' }
        )) {
            for ($hi = 0; $hi -lt $hk.Text.Length; $hi++) {
                $hotkeyBuf[$hk.Col + $hi] = $hk.Text[$hi]
            }
        }
        $hotkeyLabel.Text = -join $hotkeyBuf

        $shadowType = ('Terminal.Gui.ViewBase.ShadowStyle' -as [type]) ?? ('Terminal.Gui.Views.ShadowStyle' -as [type]) ?? ('Terminal.Gui.Drawing.ShadowStyle' -as [type])
        try {
            $btnType = [Terminal.Gui.Views.Button]
            $defShadow = $btnType.GetProperty('DefaultShadow', [Reflection.BindingFlags]'Public,Static')
            if ($defShadow -and $defShadow.CanWrite -and $shadowType) {
                $defShadow.SetValue($null, [Enum]::Parse($shadowType, 'None'))
            }
        } catch {}
        # Bottom bar: keep Refresh and Quit, plus quick-launch buttons for Windows admin consoles (fits in 80 cols).
        $btnRefresh  = [Terminal.Gui.Views.Button]::new(); $btnRefresh.Text  = 'Refresh';  $btnRefresh.X  = 0;  $btnRefresh.Y  = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnDnsMgmt  = [Terminal.Gui.Views.Button]::new(); $btnDnsMgmt.Text  = 'DNS';      $btnDnsMgmt.X  = 12; $btnDnsMgmt.Y  = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnAduc     = [Terminal.Gui.Views.Button]::new(); $btnAduc.Text     = 'ADUC';     $btnAduc.X     = 20; $btnAduc.Y     = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnGpo      = [Terminal.Gui.Views.Button]::new(); $btnGpo.Text      = 'GPO';      $btnGpo.X      = 29; $btnGpo.Y      = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnDefender = [Terminal.Gui.Views.Button]::new(); $btnDefender.Text = 'Defender'; $btnDefender.X = 37; $btnDefender.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnFirewall = [Terminal.Gui.Views.Button]::new(); $btnFirewall.Text = 'Firewall'; $btnFirewall.X = 50; $btnFirewall.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnNcpa     = [Terminal.Gui.Views.Button]::new(); $btnNcpa.Text     = 'Net';      $btnNcpa.X     = 63; $btnNcpa.Y     = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnActions  = [Terminal.Gui.Views.Button]::new(); $btnActions.Text  = 'Actions';  $btnActions.X  = 71; $btnActions.Y  = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        $btnQuit     = [Terminal.Gui.Views.Button]::new(); $btnQuit.Text     = 'Quit';     $btnQuit.X     = 83; $btnQuit.Y     = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
        foreach ($b in @($btnRefresh, $btnDnsMgmt, $btnAduc, $btnGpo, $btnDefender, $btnFirewall, $btnNcpa, $btnActions, $btnQuit)) {
            if ($shadowType -and $b.PSObject.Properties['ShadowStyle']) {
                try { $b.ShadowStyle = [Enum]::Parse($shadowType, 'None') } catch {}
            }
            if ($b.PSObject.Properties['NoDecorations']) {
                try { $b.NoDecorations = $true; $b.Text = "[ $($b.Text) ]" } catch {}
            }
        }

        # Apply dark high-contrast Terminal.Gui v2 theme safely (Color is a struct in v2, not an enum).
        try {
            $schemeType = ('Terminal.Gui.Drawing.Scheme' -as [type]) ?? ('Terminal.Gui.Drawing.ColorScheme' -as [type]) ?? ('Terminal.Gui.Configuration.Scheme' -as [type])
            $attrType = ('Terminal.Gui.Drawing.Attribute' -as [type])
            $colorType = ('Terminal.Gui.Drawing.Color' -as [type]) ?? ('Terminal.Gui.Color' -as [type])
            $colorNameType = ('Terminal.Gui.Drawing.ColorName' -as [type]) ?? ('Terminal.Gui.ColorName' -as [type])
            $resolveColor = {
                param([string]$Name)
                $rgbMap = @{
                    Black = @(0,0,0); White = @(255,255,255); Cyan = @(0,175,175); BrightCyan = @(0,255,255)
                    Blue = @(0,95,175); BrightYellow = @(255,255,85); BrightGreen = @(85,255,85)
                    Green = @(0,150,0); Orange = @(255,140,0); DarkOrange = @(175,75,0)
                    BrightMagenta = @(255,85,255); DarkGray = @(68,68,68); Red = @(175,0,0); BrightRed = @(255,85,85)
                }
                # Orange / DarkOrange are absent from ColorName; use RGB directly and fall back to Green if unsupported.
                if ($Name -in @('Orange', 'DarkOrange')) {
                    $rgb = $rgbMap[$Name]
                    try {
                        return $colorType::new([int]$rgb[0], [int]$rgb[1], [int]$rgb[2])
                    } catch {
                        $Name = if ($Name -eq 'Orange') { 'BrightGreen' } else { 'Green' }
                    }
                }
                if ($colorNameType -and $colorNameType.IsEnum) {
                    try { return $colorType::new([Enum]::Parse($colorNameType, $Name)) } catch {}
                }
                if ($colorType.IsEnum) {
                    try { return [Enum]::Parse($colorType, $Name) } catch {}
                }
                $prop = $colorType.GetProperty($Name, [Reflection.BindingFlags]'Public,Static')
                if ($prop) { return $prop.GetValue($null) }
                $fld = $colorType.GetField($Name, [Reflection.BindingFlags]'Public,Static')
                if ($fld) { return $fld.GetValue($null) }
                $rgb = $rgbMap[$Name]
                return $colorType::new([int]$rgb[0], [int]$rgb[1], [int]$rgb[2])
            }
            if ($schemeType -and $attrType -and $colorType) {
                $mkAttr = {
                    param([string]$Fg, [string]$Bg)
                    $fgVal = & $resolveColor $Fg
                    $bgVal = & $resolveColor $Bg
                    try {
                        # Terminal.Gui v2 Attribute(in Color, in Color) requires [ref] in PowerShell.
                        $attrType::new([ref]$fgVal, [ref]$bgVal)
                    } catch {
                        $attrType::new($fgVal, $bgVal)
                    }
                }
                $mkScheme = {
                    param($Normal, $Focus, $HotNormal, $HotFocus)
                    try {
                        return $schemeType::new([ref]$Normal, [ref]$Focus, [ref]$HotNormal, [ref]$HotFocus, [ref]$Normal)
                    } catch {
                        try {
                            return $schemeType::new($Normal, $Focus, $HotNormal, $HotFocus, $Normal)
                        } catch {
                            $s = $schemeType::new()
                            $s.Normal = $Normal
                            $s.Focus = $Focus
                            $s.HotNormal = $HotNormal
                            $s.HotFocus = $HotFocus
                            return $s
                        }
                    }
                }
                $setViewScheme = {
                    param($View, $Scheme)
                    if ($View.PSObject.Methods['SetScheme']) {
                        try { $View.SetScheme($Scheme) } catch { $View.SetScheme([ref]$Scheme) }
                    } elseif ($View.PSObject.Properties['ColorScheme']) {
                        $View.ColorScheme = $Scheme
                    }
                }

                # Primary accent: Orange (falls back to Green if RGB Color ctor is unavailable). Outlines & body text stay White.
                $baseScheme   = & $mkScheme (& $mkAttr 'White' 'Black')      (& $mkAttr 'Black' 'Orange')       (& $mkAttr 'Orange' 'Black')            (& $mkAttr 'Black' 'BrightYellow')
                $frameScheme  = & $mkScheme (& $mkAttr 'White' 'Black')      (& $mkAttr 'Black' 'Orange')       (& $mkAttr 'Orange' 'Black')            (& $mkAttr 'Black' 'BrightYellow')
                $menuScheme   = & $mkScheme (& $mkAttr 'White' 'Black')      (& $mkAttr 'Black' 'Orange')       (& $mkAttr 'Orange' 'Black')            (& $mkAttr 'Black' 'BrightYellow')
                $itemsScheme  = & $mkScheme (& $mkAttr 'White' 'Black')      (& $mkAttr 'Black' 'Orange')       (& $mkAttr 'Orange' 'Black')            (& $mkAttr 'Black' 'BrightYellow')
                $panelScheme  = & $mkScheme (& $mkAttr 'Orange' 'Black')     (& $mkAttr 'Black' 'Orange')       (& $mkAttr 'BrightYellow' 'Black')      (& $mkAttr 'Black' 'Orange')
                $statusScheme = & $mkScheme (& $mkAttr 'Orange' 'Black')     (& $mkAttr 'Orange' 'Black')       (& $mkAttr 'Orange' 'Black')            (& $mkAttr 'Orange' 'Black')
                $btnScheme    = & $mkScheme (& $mkAttr 'White' 'DarkOrange') (& $mkAttr 'Black' 'Orange')       (& $mkAttr 'BrightYellow' 'DarkOrange') (& $mkAttr 'Black' 'Orange')
                $quitScheme   = & $mkScheme (& $mkAttr 'White' 'Red')        (& $mkAttr 'Black' 'BrightYellow') (& $mkAttr 'BrightYellow' 'Red')        (& $mkAttr 'Black' 'BrightYellow')
                $alertScheme  = & $mkScheme (& $mkAttr 'BrightRed' 'Black')  (& $mkAttr 'Black' 'BrightRed')    (& $mkAttr 'BrightRed' 'Black')        (& $mkAttr 'Black' 'BrightRed')
                $rowSchemes = @{
                    'Ok'     = (& $mkScheme (& $mkAttr 'BrightGreen' 'Black')   (& $mkAttr 'Black' 'BrightGreen')   (& $mkAttr 'BrightGreen' 'Black')   (& $mkAttr 'Black' 'BrightGreen'))
                    'Fail'   = (& $mkScheme (& $mkAttr 'BrightRed' 'Black')     (& $mkAttr 'Black' 'BrightRed')     (& $mkAttr 'BrightRed' 'Black')     (& $mkAttr 'Black' 'BrightRed'))
                    'Warn'   = (& $mkScheme (& $mkAttr 'BrightYellow' 'Black')  (& $mkAttr 'Black' 'BrightYellow')  (& $mkAttr 'BrightYellow' 'Black')  (& $mkAttr 'Black' 'BrightYellow'))
                    'Stale'  = (& $mkScheme (& $mkAttr 'BrightMagenta' 'Black') (& $mkAttr 'Black' 'BrightMagenta') (& $mkAttr 'BrightMagenta' 'Black') (& $mkAttr 'Black' 'BrightMagenta'))
                    'Header' = (& $mkScheme (& $mkAttr 'Orange' 'Black')        (& $mkAttr 'Black' 'Orange')        (& $mkAttr 'Orange' 'Black')        (& $mkAttr 'Black' 'Orange'))
                    'Normal' = $itemsScheme
                }
                $warnScheme   = & $mkScheme (& $mkAttr 'BrightYellow' 'Black') (& $mkAttr 'Black' 'BrightYellow') (& $mkAttr 'BrightYellow' 'Black')      (& $mkAttr 'Black' 'BrightYellow')
                $script:TuiSchemes = @{
                    Frame  = $frameScheme
                    Panel  = $panelScheme
                    Base   = $baseScheme
                    Menu   = $menuScheme
                    Items  = $itemsScheme
                    Warn   = $warnScheme
                    Status = $statusScheme
                    Alert  = $alertScheme
                    Btn    = $btnScheme
                    Quit   = $quitScheme
                    Rows   = $rowSchemes
                }
                $script:ApplyViewScheme = $setViewScheme

                # Per-cell badge coloring inside TableView: only status tags ([OK], [WARN], [FAIL], [STALE]) are colored;
                # body text stays White, while section headers (Orange) and outage banners (Red) span the whole row.
                $script:UseBadgeColumn = $false
                if ($useTableView -and $itemList.Style -and $itemList.Style.PSObject.Properties['RowColorGetter']) {
                    try {
                        $script:CurrentRowTones = @()
                        $script:CurrentBadgeTones = @()
                        $getterSb = {
                            param($rowArgs)
                            $ri = if ($null -ne $rowArgs -and $rowArgs.PSObject.Properties['RowIndex']) { [int]$rowArgs.RowIndex } else { -1 }
                            if ($ri -ge 0 -and $ri -lt $script:CurrentRowTones.Count) {
                                $tone = $script:CurrentRowTones[$ri]
                                if ($script:TuiSchemes.Rows.ContainsKey($tone)) { return $script:TuiSchemes.Rows[$tone] }
                            }
                            return $script:TuiSchemes.Rows['Normal']
                        }
                        $propInfo = $itemList.Style.GetType().GetProperty('RowColorGetter')
                        if ($propInfo -and $propInfo.CanWrite) {
                            $invokeMethod = $propInfo.PropertyType.GetMethod('Invoke')
                            $retType = if ($invokeMethod) { $invokeMethod.ReturnType } else { $null }
                            if ($null -eq $retType -or $retType.IsAssignableFrom($schemeType) -or $retType -eq [object]) {
                                $itemList.Style.RowColorGetter = $getterSb -as $propInfo.PropertyType
                            }
                        }
                        if ($itemList.Style.PSObject.Methods['GetOrCreateColumnStyle']) {
                            $colStyle = $itemList.Style.GetOrCreateColumnStyle([int]0)
                            if ($colStyle) {
                                $cProp = $colStyle.GetType().GetProperty('ColorGetter')
                                if ($cProp -and $cProp.CanWrite) {
                                    $cellGetterSb = {
                                        param($cellArgs)
                                        $ri = if ($null -ne $cellArgs -and $cellArgs.PSObject.Properties['RowIndex']) { [int]$cellArgs.RowIndex } else { -1 }
                                        if ($ri -ge 0 -and $ri -lt $script:CurrentBadgeTones.Count) {
                                            $bTone = $script:CurrentBadgeTones[$ri]
                                            if ($bTone -and $script:TuiSchemes.Rows.ContainsKey($bTone)) {
                                                return $script:TuiSchemes.Rows[$bTone]
                                            }
                                        }
                                        return $null
                                    }
                                    $cInvoke = $cProp.PropertyType.GetMethod('Invoke')
                                    $cRet = if ($cInvoke) { $cInvoke.ReturnType } else { $null }
                                    if ($null -eq $cRet -or $cRet.IsAssignableFrom($schemeType) -or $cRet -eq [object]) {
                                        $colStyle.ColorGetter = $cellGetterSb -as $cProp.PropertyType
                                        $script:UseBadgeColumn = $true
                                    }
                                }
                            }
                        }
                    } catch {
                        $statusLabel.Text = "Row color error: $($_.Exception.Message)"
                    }
                }

                & $setViewScheme $window $baseScheme
                & $setViewScheme $bannerFrame $baseScheme
                & $setViewScheme $bannerGroup $baseScheme
                & $setViewScheme $bannerLabel $panelScheme
                & $setViewScheme $bannerMeta $baseScheme
                & $setViewScheme $navFrame $frameScheme
                & $setViewScheme $navList $menuScheme
                & $setViewScheme $topLeft $frameScheme
                & $setViewScheme $topLeftText $itemsScheme
                & $setViewScheme $topRight $frameScheme
                & $setViewScheme $topRightText $itemsScheme
                & $setViewScheme $secCardFrame $frameScheme
                & $setViewScheme $secCardLabel $itemsScheme
                & $setViewScheme $listBox $frameScheme
                & $setViewScheme $itemList $itemsScheme
                & $setViewScheme $homeGrid $baseScheme
                foreach ($cf in $homeCardFrames) { & $setViewScheme $cf $frameScheme }
                foreach ($cl in $homeCardLabels) { & $setViewScheme $cl $itemsScheme }
                & $setViewScheme $homeActFrame $frameScheme
                & $setViewScheme $homeActLabel $itemsScheme
                & $setViewScheme $statusLabel $itemsScheme
                & $setViewScheme $hotkeyLabel $statusScheme
                foreach ($b in @($btnRefresh, $btnDnsMgmt, $btnAduc, $btnGpo, $btnDefender, $btnFirewall, $btnNcpa, $btnActions)) { & $setViewScheme $b $btnScheme }
                & $setViewScheme $btnQuit $quitScheme
            }
        } catch {
            $statusLabel.Text = "Theme error (L$($_.InvocationInfo.ScriptLineNumber)): $($_.Exception.Message)"
        }

        $updateNavBadges = {
            $badges = Get-SectionAlertBadges -State $script:CurrentState
            $navLabels = @(for ($k = 0; $k -lt $sections.Count; $k++) {
                $name = $sections[$k]
                if ($badges.ContainsKey($name) -and $badges[$name] -gt 0) { "$name ($($badges[$name]))" } else { $name }
            })
            $prevSel = if ($null -eq $navList.SelectedItem -or $navList.SelectedItem -lt 0) { 0 } else { [Math]::Min($sections.Count - 1, [int]$navList.SelectedItem) }
            $script:SuppressNavEvent = $true
            try {
                $navList.Source = [Terminal.Gui.Views.ListWrapper[string]]::new([string[]]$navLabels)
                $navList.SelectedItem = $prevSel
            } finally {
                $script:SuppressNavEvent = $false
            }
        }

        $renderView = {
            $s = $script:CurrentState
            $alerts = Get-ScoredServiceAlerts -State $s

            $syncTime = if ($s.CollectedUtc -and $s.CollectedUtc.Length -ge 19) { $s.CollectedUtc.Substring(11, 8) + 'Z' } else { 'n/a' }
            if ($alerts.AnyDown) {
                & $updateBannerLayout @(
                    "!! ALERT: SCORED SERVICE DOWN !!"
                    "$($alerts.DownNames -join ', ') NOT RESPONDING"
                    "Host: $($s.HostProfile.HostName) | Sync: $syncTime"
                )
            } else {
                & $updateBannerLayout @(
                    "Host : $($s.HostProfile.HostName)"
                    "Role : $($SessionContext.Profile) | $syncTime"
                    "CIDR : $($SessionContext.InternalCidr)"
                )
            }

            $adLine = if ($alerts.AdDown) { "AD  : !! DOWN !! ($($alerts.AdDetail))" }
                      elseif ($s.AdInfo.Available) { "AD  : OK ($($s.AdInfo.Services.Count) DS/CS svcs | Web=$($s.AdInfo.AdcsWeb))" }
                      else { "AD  : $($s.HostProfile.Profile)" }
            $dnsLine = if ($alerts.DnsDown) { "DNS : !! DOWN !! ($($alerts.DnsDetail))" }
                       elseif ($s.Dns) { "DNS : OK ($($s.Dns.Zones.Count) zones | Probes $(@($s.DnsProbes|Where-Object Passed).Count)/$($s.DnsProbes.Count))" }
                       else { 'DNS : Not installed' }
            $topLeft.Title = if ($alerts.AdDown -or $alerts.DnsDown) { '!! AD & DNS - DOWN !!' } else { 'AD & DNS' }
            $topLeftText.Text = @($adLine, $dnsLine, "Net : $($s.HostProfile.ListeningPorts.Count) listen | $($s.HostProfile.ConnectionsCount) est.") -join "`n"

            $apOk = @($s.AuditPolicy | Where-Object Compliant).Count
            $acctCnt = if ($s.Accounts) { @($s.Accounts.Users).Count } else { 0 }
            $winrmLine = if ($alerts.WinRmDown) { "WinRM : !! DOWN !! ($($alerts.WinRmDetail))" } else { "WinRM : $($s.WinRm.ServiceStatus) | Users: $acctCnt" }
            $topRight.Title = if ($alerts.WinRmDown) { '!! FW, WinRM & Audit - DOWN !!' } else { 'FW, WinRM & Audit' }
            $topRightText.Text = @(
                "FW    : $($s.FirewallView.ScopeConflicts.Count) conflicts | $($s.FirewallView.ScoredBlocks.Count) blk"
                $winrmLine
                "Audit : $apOk/$($s.AuditPolicy.Count) OK | Scrape: $($s.Scraper.Count) | Bkup: $($s.Backups.Count)"
            ) -join "`n"

            if ($script:TuiSchemes -and $script:ApplyViewScheme) {
                # Color roles: white outlines & neutral body text; orange reserved for banner/headers/focus/hotkeys;
                # green/yellow/red strictly signal health & attention.
                $dnsFailCnt = @($s.DnsProbes | Where-Object { -not $_.Passed }).Count
                $fwIssueCnt = $s.FirewallView.ScopeConflicts.Count + $s.FirewallView.ScoredBlocks.Count
                $apGapCnt = @($s.AuditPolicy | Where-Object { -not $_.Compliant }).Count

                $leftFrameScheme = if ($alerts.AdDown -or $alerts.DnsDown) { $script:TuiSchemes.Alert } else { $script:TuiSchemes.Frame }
                $leftTextScheme = if ($alerts.AdDown -or $alerts.DnsDown) { $script:TuiSchemes.Alert }
                                  elseif ($dnsFailCnt -gt 0) { $script:TuiSchemes.Warn }
                                  else { $script:TuiSchemes.Items }
                $rightFrameScheme = if ($alerts.WinRmDown) { $script:TuiSchemes.Alert } else { $script:TuiSchemes.Frame }
                $rightTextScheme = if ($alerts.WinRmDown) { $script:TuiSchemes.Alert }
                                   elseif ($fwIssueCnt -gt 0 -or $apGapCnt -gt 0) { $script:TuiSchemes.Warn }
                                   else { $script:TuiSchemes.Items }
                $metaScheme = if ($alerts.AnyDown) { $script:TuiSchemes.Alert } else { $script:TuiSchemes.Base }
                & $script:ApplyViewScheme $topLeft $leftFrameScheme
                & $script:ApplyViewScheme $topLeftText $leftTextScheme
                & $script:ApplyViewScheme $topRight $rightFrameScheme
                & $script:ApplyViewScheme $topRightText $rightTextScheme
                & $script:ApplyViewScheme $bannerMeta $metaScheme
                if ($alerts.AnyDown) {
                    $statusLabel.Text = "[ALERT] $($alerts.BannerText)"
                    & $script:ApplyViewScheme $statusLabel $script:TuiSchemes.Alert
                } elseif ($statusLabel.Text.StartsWith('[ALERT]')) {
                    $statusLabel.Text = ''
                    & $script:ApplyViewScheme $statusLabel $script:TuiSchemes.Items
                }
            } elseif ($alerts.AnyDown) {
                $statusLabel.Text = "[ALERT] $($alerts.BannerText)"
            } elseif ($statusLabel.Text.StartsWith('[ALERT]')) {
                $statusLabel.Text = ''
            }

            $i = if ($null -eq $navList.SelectedItem -or $navList.SelectedItem -lt 0) { 0 } else { [Math]::Min($sections.Count - 1, [int]$navList.SelectedItem) }
            $sec = $sections[$i]
            if ($sec -eq 'Home') {
                $homeGrid.Visible = $true
                $secCardFrame.Visible = $false
                $listBox.Visible = $false
                $script:LastRenderedSection = $sec
                $cards = @(Get-HomeCardData -State $s)
                for ($ci = 0; $ci -lt [Math]::Min($cards.Count, $homeCardFrames.Count); $ci++) {
                    $c = $cards[$ci]
                    $homeCardFrames[$ci].Title = if ($c.Tone -eq 'Fail') { "!! $($c.Title) - DOWN !!" } else { $c.Title }
                    $homeCardLabels[$ci].Text = ($c.Lines | ForEach-Object { ConvertTo-PaladwinSafeText $_ -SingleLine }) -join "`n"
                    if ($script:TuiSchemes -and $script:ApplyViewScheme) {
                        $fScheme = if ($c.Tone -eq 'Fail') { $script:TuiSchemes.Alert } else { $script:TuiSchemes.Frame }
                        $lScheme = if ($c.Tone -eq 'Fail') { $script:TuiSchemes.Alert }
                                   elseif ($c.Tone -eq 'Warn') { $script:TuiSchemes.Warn }
                                   else { $script:TuiSchemes.Items }
                        & $script:ApplyViewScheme $homeCardFrames[$ci] $fScheme
                        & $script:ApplyViewScheme $homeCardLabels[$ci] $lScheme
                    }
                }
                $actCap = if ($script:LastTuiRows -gt 26) { [Math]::Min(12, $script:LastTuiRows - 26) } else { 4 }
                $homeActLabel.Text = (Get-HomeActivityLines -State $s -Limit $actCap | ForEach-Object { ConvertTo-PaladwinSafeText $_ -SingleLine }) -join "`n"
                return
            }
            $homeGrid.Visible = $false
            $secCardFrame.Visible = $true
            $listBox.Visible = $true
            $secCard = Get-SectionSummaryCard -State $s -Section $sec
            $secCardFrame.Title = if ($secCard.Tone -eq 'Fail') { "!! $($secCard.Title) !!" } else { $secCard.Title }
            $secCardLabel.Text = ($secCard.Lines | ForEach-Object { ConvertTo-PaladwinSafeText $_ -SingleLine }) -join "`n"
            if ($script:TuiSchemes -and $script:ApplyViewScheme) {
                $scFrame = if ($secCard.Tone -eq 'Fail') { $script:TuiSchemes.Alert } else { $script:TuiSchemes.Frame }
                $scLabel = if ($secCard.Tone -eq 'Fail') { $script:TuiSchemes.Alert }
                           elseif ($secCard.Tone -eq 'Warn') { $script:TuiSchemes.Warn }
                           else { $script:TuiSchemes.Items }
                & $script:ApplyViewScheme $secCardFrame $scFrame
                & $script:ApplyViewScheme $secCardLabel $scLabel
            }
            $curItemIdx = & $getItemRow
            $prevItemSel = if ($script:LastRenderedSection -eq $sec -and $null -ne $curItemIdx -and $curItemIdx -ge 0) { [int]$curItemIdx } else { 0 }
            if ($script:LastRenderedSection -ne $sec) { $script:TrackedTableRow = 0 }
            $script:LastRenderedSection = $sec
            $listBox.Title = if ($sec -eq 'Tools') { 'Tools (Enter to install selected)' } else { $sec }
            $lines = @(Get-SectionLines -State $s -Section $sec | ForEach-Object { ConvertTo-PaladwinSafeText $_ -SingleLine })
            if (-not $lines.Count) { $lines = @('(empty)') }
            $parsedLines = @($lines | ForEach-Object { Split-PaladwinLine $_ })
            if ($useTableView -and $script:UseBadgeColumn) {
                $script:CurrentRowTones = @($parsedLines | ForEach-Object { if ($_.FullRow) { $_.Tone } else { 'Normal' } })
                $script:CurrentBadgeTones = @($parsedLines | ForEach-Object { if ($_.FullRow -or -not $_.Badge) { '' } else { $_.Tone } })
            } else {
                $script:CurrentRowTones = @($lines | ForEach-Object { Get-RowTone $_ })
                $script:CurrentBadgeTones = @()
            }
            $script:ToolRowMap = @{}
            if ($sec -eq 'Tools') {
                for ($li = 0; $li -lt $s.Tools.Count; $li++) {
                    # Row 0 is the section header line; tool rows start at index 1.
                    $script:ToolRowMap[$li + 1] = [string]$s.Tools[$li].Tool
                }
            }
            if ($useTableView) {
                $dt = [System.Data.DataTable]::new()
                if ($script:UseBadgeColumn) {
                    $null = $dt.Columns.Add('Status', [string])
                    $null = $dt.Columns.Add('Text', [string])
                    foreach ($pl in $parsedLines) { $null = $dt.Rows.Add([string]$pl.Badge, [string]$pl.Body) }
                } else {
                    $null = $dt.Columns.Add('Line', [string])
                    foreach ($ln in $lines) { $null = $dt.Rows.Add($ln) }
                }
                $itemList.Table = $dtSourceType::new($dt)
                if ($lines.Count -gt 0) {
                    & $setItemRow ([Math]::Min($lines.Count - 1, $prevItemSel))
                }
            } else {
                $itemList.Source = [Terminal.Gui.Views.ListWrapper[string]]::new([string[]]$lines)
                if ($lines.Count -gt 0) {
                    & $setItemRow ([Math]::Min($lines.Count - 1, $prevItemSel))
                }
            }
        }

        $navList.SelectedItem = 0
        $script:SuppressNavEvent = $false
        $bindEvent = {
            param($Target, [string[]]$Names, [scriptblock]$Handler)
            foreach ($name in $Names) {
                $method = "add_$name"
                if ($Target.PSObject.Methods[$method]) {
                    $null = $Target."$method"($Handler)
                    return $name
                }
            }
            throw "Control $($Target.GetType().FullName) lacks expected events: $($Names -join ', ')"
        }
        $null = & $bindEvent $navList @('ValueChanged', 'SelectedItemChanged') { if (-not $script:SuppressNavEvent) { & $renderView } }
        $null = & $bindEvent $btnRefresh @('Accepted', 'Accepting', 'Clicked') {
            $statusLabel.Text = 'Refreshing full inventory...'
            Update-MonitorState -State $MonitorState
            $script:CurrentState = Get-PaladwinState -SessionContext $SessionContext -MonitorState $MonitorState
            & $updateNavBadges
            & $renderView
            $statusLabel.Text = "Refreshed at $($script:CurrentState.CollectedUtc)"
        }
        $launchBtnMap = @(
            @{ Btn = $btnDnsMgmt;  App = 'DnsMgmt' }
            @{ Btn = $btnAduc;     App = 'ADUC' }
            @{ Btn = $btnGpo;      App = 'GPO' }
            @{ Btn = $btnDefender; App = 'Defender' }
            @{ Btn = $btnFirewall; App = 'Firewall' }
            @{ Btn = $btnNcpa;     App = 'Ncpa' }
        )
        foreach ($entry in $launchBtnMap) {
            $appKey = $entry.App
            $null = & $bindEvent $entry.Btn @('Accepted', 'Accepting', 'Clicked') {
                try {
                    $statusLabel.Text = Start-PaladwinApp -AppName $appKey
                } catch {
                    $statusLabel.Text = "Launch $appKey failed: $($_.Exception.Message)"
                }
            }.GetNewClosure()
        }
        $null = & $bindEvent $btnActions @('Accepted', 'Accepting', 'Clicked') {
            try {
                if ($script:OpenActionsMenu) { & $script:OpenActionsMenu }
            } catch {
                $statusLabel.Text = "Actions menu failed: $($_.Exception.Message)"
            }
        }
        $null = & $bindEvent $btnQuit @('Accepted', 'Accepting', 'Clicked') { $app.RequestStop() }

        # Keyboard-only navigation + F-key hotkeys:
        # - F5 Refresh | F6 DNS (dnsmgmt.msc) | F7 ADUC | F8 GPO | F9 Defender | F10 Firewall (wf.msc) | F11 ncpa.cpl | F12 Actions
        # - Enter on a Tools row -> install selected tool
        # - RightArrow on Sections -> Items; LeftArrow on Items -> Sections
        # - DownArrow at bottom of Sections/Items -> Bottom button bar (Refresh)
        # - UpArrow on any bottom button -> Items; LeftArrow/RightArrow wraps across bottom buttons
        # - Esc from anywhere -> Sections
        try {
            $buttons = @($btnRefresh, $btnDnsMgmt, $btnAduc, $btnGpo, $btnDefender, $btnFirewall, $btnNcpa, $btnActions, $btnQuit)
            $getKeyName = {
                param($KeyObj)
                if ($null -ne $KeyObj -and $KeyObj.PSObject.Properties['KeyCode']) { [string]$KeyObj.KeyCode } else { [string]$KeyObj }
            }
            $markHandled = {
                param($KeyObj)
                if ($null -ne $KeyObj -and $KeyObj.PSObject.Properties['Handled']) { $KeyObj.Handled = $true }
            }
            $showMenuDialog = {
                param(
                    [string]$Title,
                    [string[]]$Items,
                    [int]$Width = 58
                )
                $prevWinTitle = $null
                try { $prevWinTitle = [Console]::Title } catch {}
                if (-not $prevWinTitle) { try { $prevWinTitle = $Host.UI.RawUI.WindowTitle } catch {} }
                if (-not $prevWinTitle) { $prevWinTitle = "PALADWIN | $($script:CurrentState.HostProfile.HostName)" }

                $dlg = [Terminal.Gui.Views.Dialog]::new()
                $dlg.Title = $Title
                $maxW = if ($script:LastTuiCols -gt 24) { $script:LastTuiCols - 4 } else { 76 }
                $maxH = if ($script:LastTuiRows -gt 12) { $script:LastTuiRows - 4 } else { 20 }
                $dlg.Width = [Math]::Min($Width, $maxW)
                $dlg.Height = [Math]::Min([Math]::Max(8, $Items.Count + 5), $maxH)

                $menuList = [Terminal.Gui.Views.ListView]::new()
                $menuList.X = 1; $menuList.Y = 0
                $menuList.Width = [Terminal.Gui.ViewBase.Dim]::Fill(1)
                $menuList.Height = [Terminal.Gui.ViewBase.Dim]::Fill(2)
                $menuList.Source = [Terminal.Gui.Views.ListWrapper[string]]::new([string[]]$Items)
                # Land on first selectable (non-heading) item.
                $firstSel = 0
                for ($fi = 0; $fi -lt $Items.Count; $fi++) {
                    if ($Items[$fi] -notmatch '^\s*---\s') { $firstSel = $fi; break }
                }
                $menuList.SelectedItem = $firstSel

                $btnRun = [Terminal.Gui.Views.Button]::new(); $btnRun.Text = 'Run'; $btnRun.X = 1; $btnRun.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
                $btnCancel = [Terminal.Gui.Views.Button]::new(); $btnCancel.Text = 'Cancel'; $btnCancel.X = 11; $btnCancel.Y = [Terminal.Gui.ViewBase.Pos]::AnchorEnd(1)
                foreach ($mb in @($btnRun, $btnCancel)) {
                    if ($shadowType -and $mb.PSObject.Properties['ShadowStyle']) {
                        try { $mb.ShadowStyle = [Enum]::Parse($shadowType, 'None') } catch {}
                    }
                    if ($mb.PSObject.Properties['NoDecorations']) {
                        try { $mb.NoDecorations = $true; $mb.Text = "[ $($mb.Text) ]" } catch {}
                    }
                }
                if ($script:TuiSchemes -and $script:ApplyViewScheme) {
                    & $script:ApplyViewScheme $dlg $script:TuiSchemes.Frame
                    & $script:ApplyViewScheme $menuList $script:TuiSchemes.Menu
                    & $script:ApplyViewScheme $btnRun $script:TuiSchemes.Btn
                    & $script:ApplyViewScheme $btnCancel $script:TuiSchemes.Quit
                }

                $script:MenuDialogPicked = -1
                $closeDlg = {
                    try { $app.RequestStop($dlg) } catch { $app.RequestStop() }
                }
                $acceptPick = {
                    $sel = if ($null -eq $menuList.SelectedItem) { -1 } else { [int]$menuList.SelectedItem }
                    # Skip non-selectable section headings without closing the menu.
                    if ($sel -ge 0 -and $sel -lt $Items.Count -and $Items[$sel] -match '^\s*---\s') { return }
                    $script:MenuDialogPicked = $sel
                    & $closeDlg
                }
                $null = & $bindSafe $btnRun 'Accepted' { & $acceptPick }
                $null = & $bindSafe $btnRun 'Clicked' { & $acceptPick }
                $null = & $bindSafe $btnCancel 'Accepted' { $script:MenuDialogPicked = -1; & $closeDlg }
                $null = & $bindSafe $btnCancel 'Clicked' { $script:MenuDialogPicked = -1; & $closeDlg }
                $null = & $bindSafe $menuList 'OpenSelectedItem' { param($s, $e) & $acceptPick }
                $null = & $bindSafe $menuList 'Accepted' { param($s, $e) & $acceptPick }
                $null = & $bindSafe $menuList 'KeyDown' {
                    param($s, $key)
                    $kn = & $getKeyName $key
                    if ($kn -eq '13' -or $kn -match '\b(Enter|Return)\b') {
                        & $acceptPick; & $markHandled $key
                    } elseif ($kn -match '^(Esc|Escape)$') {
                        $script:MenuDialogPicked = -1; & $closeDlg; & $markHandled $key
                    }
                }
                $null = & $bindSafe $dlg 'KeyDown' {
                    param($s, $key)
                    $kn = & $getKeyName $key
                    if ($kn -match '^(Esc|Escape)$') {
                        $script:MenuDialogPicked = -1; & $closeDlg; & $markHandled $key
                    }
                }

                $null = $dlg.Add($menuList, $btnRun, $btnCancel)
                $null = $menuList.SetFocus()
                try {
                    $app.Run($dlg)
                } finally {
                    $dlg.Dispose()
                    try { [Console]::Title = $prevWinTitle } catch {}
                    try { $Host.UI.RawUI.WindowTitle = $prevWinTitle } catch {}
                }
                return [int]$script:MenuDialogPicked
            }

            $openToolsMenu = {
                $toolsList = @($script:CurrentState.Tools)
                if (-not $toolsList.Count) {
                    $statusLabel.Text = 'No tools found in inventory.'
                    return
                }
                $labels = @($toolsList | ForEach-Object {
                    $mark = if ($_.Installed) { '[OK     ]' } else { '[MISSING]' }
                    "$mark $($_.Tool) ($($_.Method))"
                })
                $pick = & $showMenuDialog -Title 'Install / Update Tool (Enter to run, Esc to close)' -Items $labels -Width 64
                if ($pick -ge 0 -and $pick -lt $toolsList.Count) {
                    $toolName = [string]$toolsList[$pick].Tool
                    try {
                        $statusLabel.Text = "Installing $toolName..."
                        if ($statusLabel.PSObject.Methods['SetNeedsDraw']) { $statusLabel.SetNeedsDraw() }
                        $null = Invoke-PaladwinToolInstall -ToolName $toolName
                        $script:CurrentState.Tools = @(Get-ToolInstallStatus -InstallDir $script:Workspace.BaseDirectory)
                        & $updateNavBadges; & $renderView
                        $statusLabel.Text = "Install finished: $toolName"
                    } catch {
                        $statusLabel.Text = "Install $toolName failed: $($_.Exception.Message)"
                    }
                }
            }

            $openAppsMenu = {
                $apps = @(
                    @{ Label = 'DNS Manager (dnsmgmt.msc)';                App = 'DnsMgmt' }
                    @{ Label = 'AD Users & Computers (dsa.msc)';           App = 'ADUC' }
                    @{ Label = 'Group Policy (gpmc.msc / gpedit.msc)';     App = 'GPO' }
                    @{ Label = 'Windows Defender / Security';              App = 'Defender' }
                    @{ Label = 'Firewall w/ Advanced Security (wf.msc)';   App = 'Firewall' }
                    @{ Label = 'Network Connections (ncpa.cpl)';           App = 'Ncpa' }
                )
                $pick = & $showMenuDialog -Title 'Open Admin Console' -Items @($apps | ForEach-Object { $_.Label }) -Width 54
                if ($pick -ge 0 -and $pick -lt $apps.Count) {
                    try {
                        $statusLabel.Text = Start-PaladwinApp -AppName $apps[$pick].App
                    } catch {
                        $statusLabel.Text = "Launch failed: $($_.Exception.Message)"
                    }
                }
            }

            $openActionsMenu = {
                $curSecIdx = if ($null -eq $navList.SelectedItem -or $navList.SelectedItem -lt 0) { 0 } else { [Math]::Min($sections.Count - 1, [int]$navList.SelectedItem) }
                $curSec = $sections[$curSecIdx]
                $allModActions = @(
                    @{ Label = 'DNS Backup (export zones & config)';         Id = 'DnsBackup';   Secs = @('AD', 'DNS', 'Backups & Actions') }
                    @{ Label = 'DNS Restore (from latest backup)';           Id = 'DnsRestore';  Secs = @('DNS', 'Backups & Actions') }
                    @{ Label = 'DNS Logging (enable query + analytical)';    Id = 'DnsLogging';  Secs = @('DNS', 'Logs & Audit') }
                    @{ Label = 'WinRM Backup (config, listeners, rules)';    Id = 'WinRmBackup'; Secs = @('WinRM', 'Backups & Actions') }
                    @{ Label = 'Apply AuditPol & PowerShell Logging';        Id = 'AuditPol';    Secs = @('Hardening', 'Logs & Audit') }
                    @{ Label = 'Firewall Restore (latest .wfw backup)';      Id = 'FwRestore';   Secs = @('Firewall', 'Backups & Actions') }
                    @{ Label = 'Run Hotspot Scraper Scan';                   Id = 'Scrape';      Secs = @('Scraper') }
                    @{ Label = 'Export Snapshot JSON';                       Id = 'Export';      Secs = @('Home', 'Backups & Actions') }
                )
                $secFirst = @($allModActions | Where-Object { $curSec -in $_.Secs })
                $secRest = @($allModActions | Where-Object { $curSec -notin $_.Secs })
                $actions = @()
                if ($curSec -eq 'Tools') {
                    $actions += @(
                        @{ Label = "--- $curSec Actions ---";                  Id = '' }
                        @{ Label = 'Install Tool... (popup picker)';           Id = 'ToolsMenu' }
                    )
                } elseif ($secFirst.Count) {
                    $actions += @(@{ Label = "--- $curSec Actions ---"; Id = '' }) + $secFirst
                }
                $actions += @(
                    @{ Label = '--- Quick Pickers ---';                      Id = '' }
                    @{ Label = 'Install Tool... (popup picker)';             Id = 'ToolsMenu' }
                    @{ Label = 'Open Admin Console... (popup picker)';       Id = 'AppsMenu' }
                )
                if ($secRest.Count) {
                    $actions += @(@{ Label = '--- Other Module Actions ---'; Id = '' }) + $secRest
                }
                $actions += @(
                    @{ Label = '--- Legacy Scripts (New Window) ---';        Id = '' }
                    @{ Label = 'Run shed-hardening.ps1';                     Id = 'ScriptHardening' }
                    @{ Label = 'Run shed-dns.ps1';                           Id = 'ScriptDns' }
                    @{ Label = 'Run shed-installs.ps1';                      Id = 'ScriptInstalls' }
                    @{ Label = 'Run shed-scraper.ps1';                       Id = 'ScriptScraper' }
                )
                $pick = & $showMenuDialog -Title 'Actions Menu (F12 | Enter to run | Esc to close)' -Items @($actions | ForEach-Object { $_.Label }) -Width 60
                if ($pick -lt 0 -or $pick -ge $actions.Count) { return }
                $actId = $actions[$pick].Id
                if (-not $actId) { return }
                try {
                    switch ($actId) {
                        'ToolsMenu'   { & $openToolsMenu }
                        'AppsMenu'    { & $openAppsMenu }
                        'DnsBackup'   {
                            $res = Backup-DnsConfiguration -BackupRoot $script:Workspace.BackupsDirectory
                            $script:CurrentState.Backups = @(Get-PaladwinBackups -BackupsDirectory $script:Workspace.BackupsDirectory)
                            & $updateNavBadges; & $renderView
                            $statusLabel.Text = "DNS backup saved: $($res.Directory)"
                        }
                        'DnsRestore'  {
                            $latestDns = $script:CurrentState.Backups | Where-Object Kind -EQ 'DNS' | Select-Object -First 1
                            if (-not $latestDns) { $statusLabel.Text = 'No DNS backup found.'; break }
                            $prev = Restore-DnsFromBackup -BackupDirectory $latestDns.Path
                            $ok = & $showMenuDialog -Title "Restore $($prev.PlannedActions.Count) DNS item(s) from $($latestDns.Name)?" -Items @('Cancel (keep current DNS)', 'Apply DNS Restore') -Width 60
                            if ($ok -eq 1) {
                                $r = Restore-DnsFromBackup -BackupDirectory $latestDns.Path -Apply -ActionsFile $script:Workspace.ActionsFile
                                $statusLabel.Text = "Restored $($r.RestoredCount) DNS items from $($latestDns.Name)."
                            } else {
                                $statusLabel.Text = 'DNS restore cancelled.'
                            }
                        }
                        'DnsLogging'  {
                            $res = Set-DnsLoggingBaseline -LogDirectory (Join-Path $script:Workspace.LogsDirectory 'dns-debug') -ActionsFile $script:Workspace.ActionsFile
                            $statusLabel.Text = "DNS logging active: $($res.LogFilePath)"
                        }
                        'WinRmBackup' {
                            $res = Backup-WinRmConfiguration -BackupRoot $script:Workspace.BackupsDirectory
                            $script:CurrentState.Backups = @(Get-PaladwinBackups -BackupsDirectory $script:Workspace.BackupsDirectory)
                            & $updateNavBadges; & $renderView
                            $statusLabel.Text = "WinRM backup saved: $($res.Directory)"
                        }
                        'AuditPol'    {
                            $null = Set-AuditPolicyBaseline -ActionsFile $script:Workspace.ActionsFile
                            $script:CurrentState.AuditPolicy = @(Get-AuditPolicyStatus)
                            & $updateNavBadges; & $renderView
                            $statusLabel.Text = 'AuditPol and PowerShell logging enabled.'
                        }
                        'FwRestore'   {
                            $latestFw = $script:CurrentState.Backups | Where-Object Kind -EQ 'Firewall' | Select-Object -First 1
                            if (-not $latestFw) { $statusLabel.Text = 'No .wfw backup found.'; break }
                            $ok = & $showMenuDialog -Title "Restore Firewall from $($latestFw.Name)?" -Items @('Cancel (keep current firewall)', 'Apply Firewall Restore') -Width 60
                            if ($ok -eq 1) {
                                $null = Restore-FirewallPolicyBackup -BackupPath $latestFw.Path -ActionsFile $script:Workspace.ActionsFile
                                $statusLabel.Text = "Firewall restored from $($latestFw.Name)"
                            } else {
                                $statusLabel.Text = 'Firewall restore cancelled.'
                            }
                        }
                        'Scrape'      {
                            $statusLabel.Text = 'Running Hotspot scraper scan...'
                            if ($statusLabel.PSObject.Methods['SetNeedsDraw']) { $statusLabel.SetNeedsDraw() }
                            $res = Invoke-ScraperCollection -ScanScope Hotspots -ReportDirectory (Join-Path $script:Workspace.LogsDirectory ("scrape-" + (Get-Date -Format 'yyyyMMdd-HHmmss')))
                            $script:CurrentState.Scraper = @($res.Findings)
                            & $updateNavBadges; & $renderView
                            $statusLabel.Text = "Scraper finished: $($res.Findings.Count) findings."
                        }
                        'Export'      {
                            $p = Export-PaladwinSnapshot -State $script:CurrentState
                            $statusLabel.Text = "Snapshot saved: $p"
                        }
                        'ScriptHardening' { $statusLabel.Text = Start-PaladwinLegacyScript -ScriptName 'shed-hardening.ps1' }
                        'ScriptDns'       { $statusLabel.Text = Start-PaladwinLegacyScript -ScriptName 'shed-dns.ps1' }
                        'ScriptInstalls'  { $statusLabel.Text = Start-PaladwinLegacyScript -ScriptName 'shed-installs.ps1' }
                        'ScriptScraper'   { $statusLabel.Text = Start-PaladwinLegacyScript -ScriptName 'shed-scraper.ps1' }
                    }
                } catch {
                    $statusLabel.Text = "Action $actId failed: $($_.Exception.Message)"
                }
            }

            $script:OpenActionsMenu = $openActionsMenu

            $handleGlobalFKey = {
                param([string]$KName)
                if ($KName -eq 'F12') {
                    try {
                        & $openActionsMenu
                    } catch {
                        $statusLabel.Text = "Actions menu failed: $($_.Exception.Message)"
                    }
                    return $true
                }
                if ($KName -eq 'F5') {
                    $statusLabel.Text = 'Refreshing full inventory...'
                    Update-MonitorState -State $MonitorState
                    $script:CurrentState = Get-PaladwinState -SessionContext $SessionContext -MonitorState $MonitorState
                    & $updateNavBadges; & $renderView
                    $statusLabel.Text = "Refreshed at $($script:CurrentState.CollectedUtc)"
                    return $true
                }
                $fKeyAppMap = @{
                    'F6'  = 'DnsMgmt'
                    'F7'  = 'ADUC'
                    'F8'  = 'GPO'
                    'F9'  = 'Defender'
                    'F10' = 'Firewall'
                    'F11' = 'Ncpa'
                }
                if ($fKeyAppMap.ContainsKey($KName)) {
                    $targetApp = $fKeyAppMap[$KName]
                    try {
                        $statusLabel.Text = Start-PaladwinApp -AppName $targetApp
                    } catch {
                        $statusLabel.Text = "Launch $targetApp failed: $($_.Exception.Message)"
                    }
                    return $true
                }
                return $false
            }

            $bindSafe = {
                param($Target, [string]$EventName, [scriptblock]$Handler)
                if ($Target.PSObject.Methods["add_$EventName"]) {
                    try {
                        $null = $Target."add_$EventName"($Handler)
                        return $true
                    } catch {
                        if (-not $statusLabel.Text) {
                            $statusLabel.Text = "Event bind $EventName failed: $($_.Exception.Message)"
                        }
                    }
                }
                return $false
            }

            $null = & $bindSafe $navList 'KeyDown' {
                param($sender, $key)
                $k = & $getKeyName $key
                if (& $handleGlobalFKey $k) { & $markHandled $key; return }
                if ($k -match 'CursorRight|RightArrow|^Right$') {
                    if ($listBox.Visible) { $null = $itemList.SetFocus() }
                    & $markHandled $key
                } elseif ($k -match 'CursorDown|DownArrow|^Down$') {
                    $lastIdx = if ($navList.Source) { $navList.Source.Count - 1 } else { -1 }
                    if ($lastIdx -ge 0 -and $navList.SelectedItem -ge $lastIdx) {
                        $null = $btnRefresh.SetFocus(); & $markHandled $key
                    }
                }
            }

            # Track TableView row index via SelectedCellChanged so builds without SelectedRow still know the active row.
            $null = & $bindSafe $itemList 'SelectedCellChanged' {
                param($sender, $evArgs)
                if ($null -ne $evArgs) {
                    if ($evArgs.PSObject.Properties['NewRow']) { $script:TrackedTableRow = [int]$evArgs.NewRow }
                    elseif ($evArgs.PSObject.Properties['Row']) { $script:TrackedTableRow = [int]$evArgs.Row }
                    elseif ($evArgs.PSObject.Properties['NewCell'] -and $evArgs.NewCell -and $evArgs.NewCell.PSObject.Properties['Y']) {
                        $script:TrackedTableRow = [int]$evArgs.NewCell.Y
                    }
                }
            }

            $script:LastToolPromptAt = [DateTimeOffset]::MinValue
            $invokeSelectedToolInstall = {
                param([int]$RowIndex = -1)
                $now = [DateTimeOffset]::UtcNow
                if (($now - $script:LastToolPromptAt).TotalMilliseconds -lt 400) { return $true }
                $secIdx = if ($null -eq $navList.SelectedItem -or $navList.SelectedItem -lt 0) { 0 } else { [Math]::Min($sections.Count - 1, [int]$navList.SelectedItem) }
                if ($sections[$secIdx] -ne 'Tools') { return $false }
                $selRow = if ($RowIndex -ge 0) { $RowIndex } else { [int](& $getItemRow) }
                if (-not $script:ToolRowMap -or -not $script:ToolRowMap.ContainsKey($selRow)) {
                    $statusLabel.Text = "Row $selRow is not a tool row. Select rows 1-$($script:CurrentState.Tools.Count) and press Enter."
                    return $true
                }
                $script:LastToolPromptAt = $now
                $toolName = $script:ToolRowMap[$selRow]
                $confirmed = $true
                try {
                    $mbType = 'Terminal.Gui.Views.MessageBox' -as [type]
                    if ($mbType) {
                        $ans = $null
                        $qOk = $false
                        foreach ($attempt in @(
                            { $mbType::Query($app, 'Install Tool', "Install/update $toolName now?", [string[]]@('Install', 'Cancel')) },
                            { $mbType::Query('Install Tool', "Install/update $toolName now?", [string[]]@('Install', 'Cancel')) },
                            { $mbType::Query($app, 50, 7, 'Install Tool', "Install/update $toolName now?", [string[]]@('Install', 'Cancel')) }
                        )) {
                            try {
                                $ans = & $attempt
                                $qOk = $true
                                break
                            } catch {}
                        }
                        if (-not $qOk) { throw 'No compatible MessageBox.Query overload found.' }
                        $confirmed = ($null -ne $ans -and [int]$ans -eq 0)
                    }
                } catch {
                    $confirmed = $false
                    $statusLabel.Text = "Confirm dialog failed: $($_.Exception.Message)"
                }
                if ($confirmed) {
                    try {
                        $statusLabel.Text = "Installing $toolName..."
                        if ($statusLabel.PSObject.Methods['SetNeedsDraw']) { $statusLabel.SetNeedsDraw() }
                        $null = Invoke-PaladwinToolInstall -ToolName $toolName
                        $script:CurrentState.Tools = @(Get-ToolInstallStatus -InstallDir $script:Workspace.BaseDirectory)
                        & $updateNavBadges; & $renderView
                        $statusLabel.Text = "Install finished: $toolName"
                    } catch { $statusLabel.Text = "Install $toolName failed: $($_.Exception.Message)" }
                } else {
                    if (-not $statusLabel.Text.StartsWith('Confirm dialog failed:')) {
                        $statusLabel.Text = "Cancelled install: $toolName"
                    }
                }
                return $true
            }

            # Bind each activation event independently so one mismatched v2 signature never disables KeyDown or the other events.
            foreach ($actEvent in @('CellActivated', 'OpenSelectedItem', 'Accepted', 'Accepting')) {
                $null = & $bindSafe $itemList $actEvent {
                    param($sender, $evArgs)
                    $evRow = -1
                    if ($null -ne $evArgs) {
                        if ($evArgs.PSObject.Properties['Row']) { $evRow = [int]$evArgs.Row }
                        elseif ($evArgs.PSObject.Properties['Item']) { $evRow = [int]$evArgs.Item }
                    }
                    if (& $invokeSelectedToolInstall -RowIndex $evRow) {
                        & $markHandled $evArgs
                    }
                }
            }

            $null = & $bindSafe $itemList 'KeyDown' {
                param($sender, $key)
                $k = & $getKeyName $key
                if (& $handleGlobalFKey $k) { & $markHandled $key; return }
                if ($k -eq '13' -or $k -match '\b(Enter|Return)\b') {
                    if (& $invokeSelectedToolInstall) { & $markHandled $key; return }
                }
                if ($k -match '^(Esc|Escape)$|CursorLeft|LeftArrow|^Left$') {
                    $null = $navList.SetFocus(); & $markHandled $key
                } elseif ($k -match 'CursorDown|DownArrow|^Down$') {
                    $lastIdx = (& $getItemCount) - 1
                    $curIdx = [int](& $getItemRow)
                    if ($lastIdx -ge 0 -and $curIdx -ge $lastIdx) {
                        $null = $btnRefresh.SetFocus(); & $markHandled $key
                    }
                }
            }

            for ($bi = 0; $bi -lt $buttons.Count; $bi++) {
                $btnIdx = $bi
                $btnRef = $buttons[$bi]
                $null = & $bindSafe $btnRef 'KeyDown' {
                    param($sender, $key)
                    $k = & $getKeyName $key
                    if (& $handleGlobalFKey $k) { & $markHandled $key; return }
                    if ($k -match '^(Esc|Escape)$') {
                        $null = $navList.SetFocus(); & $markHandled $key
                    } elseif ($k -match 'CursorUp|UpArrow|^Up$') {
                        if ($listBox.Visible) { $null = $itemList.SetFocus() } else { $null = $navList.SetFocus() }
                        & $markHandled $key
                    } elseif ($k -match 'CursorRight|RightArrow|^Right$') {
                        $nextBtn = $buttons[($btnIdx + 1) % $buttons.Count]
                        $null = $nextBtn.SetFocus(); & $markHandled $key
                    } elseif ($k -match 'CursorLeft|LeftArrow|^Left$') {
                        $prevBtn = $buttons[($btnIdx - 1 + $buttons.Count) % $buttons.Count]
                        $null = $prevBtn.SetFocus(); & $markHandled $key
                    }
                }.GetNewClosure()
            }

            # Put initial focus on the Sections sidebar for immediate arrow-key browsing.
            $null = $navList.SetFocus()
        } catch {
            $statusLabel.Text = "Key handler error: $($_.Exception.Message)"
        }

        & $updateNavBadges
        & $renderView
        $null = $window.Add($bannerFrame, $navFrame, $topRow, $homeGrid, $secCardFrame, $listBox, $statusLabel, $hotkeyLabel, $btnRefresh, $btnDnsMgmt, $btnAduc, $btnGpo, $btnDefender, $btnFirewall, $btnNcpa, $btnActions, $btnQuit)

        $script:LastRenderedSection = ''
        $script:LastTuiMonPoll = [DateTimeOffset]::UtcNow
        $getTuiMonSig = {
            param($s)
            $rSig = ($s.MonitorRows | ForEach-Object { "$($_.Key)=$($_.Status):$($_.Summary)" }) -join '|'
            $aSig = ($s.MonitorActivity | Select-Object -First 5 | ForEach-Object { "$($_.Time)$($_.Severity)$($_.Summary)" }) -join '|'
            "$($s.MonitorActivity.Count)#$rSig#$aSig"
        }
        $script:LastTuiMonSig = & $getTuiMonSig $script:CurrentState

        # Single 300 ms UI timer handles:
        # 1) Live console window resizing (even when Windows conhost drops resize events)
        # 2) Non-blocking background monitor polling every 2s (redraws only when rows/activity actually change)
        try {
            if ($app.PSObject.Methods['AddTimeout']) {
                $resizeTimerToken = $app.AddTimeout([TimeSpan]::FromMilliseconds(300), [Func[bool]] {
                    & $syncScreenSize
                    if (([DateTimeOffset]::UtcNow - $script:LastTuiMonPoll).TotalMilliseconds -ge 2000) {
                        $script:LastTuiMonPoll = [DateTimeOffset]::UtcNow
                        try {
                            Update-MonitorState -State $MonitorState
                            Update-PaladwinStateMonitorOnly -State $script:CurrentState -MonitorState $MonitorState
                            $currSig = & $getTuiMonSig $script:CurrentState
                            if ($currSig -cne $script:LastTuiMonSig) {
                                $script:LastTuiMonSig = $currSig
                                & $updateNavBadges
                                & $renderView
                            }
                        } catch {}
                    }
                    return $true
                })
            }
        } catch {}

        $app.Run($window)
    } finally {
        if ($null -ne $resizeTimerToken) {
            try { $null = $app.RemoveTimeout($resizeTimerToken) } catch {}
        }
        $app.Dispose()
    }
}

try { Clear-Host } catch {}
Write-Host $script:PaladwinSplash -ForegroundColor Red -BackgroundColor Black
Start-Sleep -Milliseconds 1200

$hostProfile = Get-PaladwinHostProfile
$savedConfig = if (-not $Reconfigure) { Get-PaladwinConfig -ConfigFile $script:Workspace.ConfigFile } else { $null }
if ($savedConfig -and $savedConfig.HostName -and $savedConfig.HostName -ne $hostProfile.HostName) {
    $savedConfig = $null
}
$useSaved = [bool]($savedConfig -and -not $Reconfigure)
if ($useSaved) {
    Write-Host "`nLoaded saved config ($($script:Workspace.ConfigFile)) | CIDR=$($savedConfig.InternalCidr) | Domain=$($savedConfig.DomainName) | Probe=$($savedConfig.WebProbeUrl)" -ForegroundColor DarkCyan
    Write-Host 'Pass -Reconfigure to prompt for new values.' -ForegroundColor DarkGray
}
$session = Read-PaladwinSessionContext -HostProfile $hostProfile -SavedConfig $savedConfig -SkipPrompts:$useSaved
if (-not $useSaved) {
    try {
        $null = Save-PaladwinConfig -ConfigFile $script:Workspace.ConfigFile -SessionContext $session
        Write-Host "Saved config to $($script:Workspace.ConfigFile)" -ForegroundColor DarkGreen
    } catch {
        Write-Warning "Could not save Paladwin config: $($_.Exception.Message)"
    }
}

$script:SessionStartedAt = [DateTimeOffset]::UtcNow
$runMode = if ($ConsoleFallback) { 'ConsoleFallback' } else { 'Interactive' }
$currentUser = if ($env:USERDOMAIN -and $env:USERNAME) { "$env:USERDOMAIN\$env:USERNAME" } elseif ($env:USERNAME) { $env:USERNAME } elseif ($env:USER) { $env:USER } else { 'unknown' }
try {
    $null = Add-PaladwinAction -ActionsFile $script:Workspace.ActionsFile -Kind 'SessionStart' -Status 'OK' -Data @{ Host = $hostProfile.HostName; User = $currentUser; Mode = $runMode }
} catch {}

$mon = New-MonitorState -Profile $session.Profile -Domain $session.DomainName -WebTarget $session.WebProbeUrl
try {
    Write-Host "`nCollecting initial host inventory..." -ForegroundColor Cyan
    Update-MonitorState -State $mon
    $initialState = Get-PaladwinState -SessionContext $session -MonitorState $mon -ShowProgress

    $tuiRan = $false
    if (-not $ConsoleFallback -and (Resolve-PaladwinGui)) {
        try {
            Start-PaladwinTui -SessionContext $session -InitialState $initialState -MonitorState $mon
            $tuiRan = $true
        } catch {
            $script:GuiLoadError = "Terminal.Gui runtime error: $($_.Exception.Message)"
        }
    }
    if (-not $tuiRan) {
        Start-PaladwinConsoleFallback -SessionContext $session -InitialState $initialState -MonitorState $mon
    }
} finally {
    Stop-MonitorState -State $mon
    $elapsedSec = [Math]::Round(([DateTimeOffset]::UtcNow - $script:SessionStartedAt).TotalSeconds)
    try {
        $null = Add-PaladwinAction -ActionsFile $script:Workspace.ActionsFile -Kind 'SessionEnd' -Status 'OK' -Data @{ Host = $hostProfile.HostName; User = $currentUser; Mode = $runMode; DurationSeconds = $elapsedSec }
    } catch {}
}
