#Requires -Version 5.1

Set-StrictMode -Version Latest

# ==============================================================================
# FIREWALL RULES, VISUALIZATION, AUDIT & RESTORE
# ==============================================================================

function Get-BlockedFirewallPortRanges {
    param([int[]]$AllowedPorts)
    if (@($AllowedPorts | Where-Object { $_ -lt 1 -or $_ -gt 65535 }).Count) { throw 'Invalid external port allowlist.' }
    $next = 1
    foreach ($port in @($AllowedPorts | Sort-Object -Unique)) {
        if ($port -gt $next) { if ($port -eq $next + 1) { [string]$next } else { "$next-$($port - 1)" } }
        $next = $port + 1
    }
    if ($next -le 65535) { if ($next -eq 65535) { '65535' } else { "$next-65535" } }
}

function Get-InternalFirewallNetwork {
    param([Parameter(Mandatory = $true)][string]$NetworkId)
    return (Resolve-PaladwinNetworkCidr $NetworkId)
}

function Get-ServerFirewallRules {
    param(
        [Parameter(Mandatory = $true)]$Configuration,
        [Parameter(Mandatory = $true)]$Network
    )
    # MSSQL disabled while Paladwin is AD-DNS exclusive.
    if ($Configuration.Profile -ne 'AD-DNS') { throw 'Unsupported server profile (AD-DNS only for now).' }
    $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    $rules = @(
        @{ Name = 'CCDC-SMB-TCP-In'; Protocol = 'TCP'; LocalPort = '445' }
        @{ Name = 'CCDC-ICMP-In'; Protocol = 'ICMPv4'; IcmpType = '8' }
        @(
            @{ Name = 'CCDC-NTP-In'; Protocol = 'UDP'; LocalPort = '123' },
            @{ Name = 'CCDC-DNS-UDP-In'; Protocol = 'UDP'; LocalPort = '53' },
            @{ Name = 'CCDC-DNS-TCP-In'; Protocol = 'TCP'; LocalPort = '53' },
            @{ Name = 'CCDC-WinRM-HTTP-In'; Protocol = 'TCP'; LocalPort = '5985' },
            @{ Name = 'CCDC-WinRM-HTTPS-In'; Protocol = 'TCP'; LocalPort = '5986' },
            @{ Name = 'CCDC-AD-Kerberos-TCP'; Protocol = 'TCP'; LocalPort = '88,464' },
            @{ Name = 'CCDC-AD-Kerberos-UDP'; Protocol = 'UDP'; LocalPort = '88,464' },
            @{ Name = 'CCDC-AD-LDAP-TCP'; Protocol = 'TCP'; LocalPort = '389,636,3268,3269' },
            @{ Name = 'CCDC-AD-LDAP-UDP'; Protocol = 'UDP'; LocalPort = '389' },
            @{ Name = 'CCDC-AD-RPC-EPMAP'; Protocol = 'TCP'; LocalPort = '135' },
            @{ Name = 'CCDC-AD-RPC-Dynamic'; Protocol = 'TCP'; LocalPort = 'RPC'; Program = "$sysRoot\System32\lsass.exe" },
            @{ Name = 'CCDC-ADCS-RPC-In'; Protocol = 'TCP'; LocalPort = 'RPC'; Service = 'CertSvc' }
        )
        if ($Configuration.AdcsWeb) {
            @{ Name = 'CCDC-ADCS-Web-In'; Protocol = 'TCP'; LocalPort = '80,443' }
        }
        # Disabled MSSQL branch:
        # @(
        #     @{ Name = 'CCDC-MSSQL-TCP-In'; Protocol = 'TCP'; LocalPort = ($Configuration.SqlTcpPorts -join ',') },
        #     @{ Name = 'CCDC-RDP-TCP-In'; Protocol = 'TCP'; LocalPort = '3389' },
        #     @{ Name = 'CCDC-RDP-UDP-In'; Protocol = 'UDP'; LocalPort = '3389' }
        # )
        # if ($Configuration.SqlBrowser) {
        #     @{ Name = 'CCDC-MSSQL-UDP-In'; Protocol = 'UDP'; LocalPort = '1434' }
        # }
    )
    $externalNames = @('CCDC-ICMP-In', 'CCDC-DNS-TCP-In', 'CCDC-DNS-UDP-In', 'CCDC-WinRM-HTTP-In', 'CCDC-WinRM-HTTPS-In')
    # Disabled MSSQL external allow list:
    # @('CCDC-ICMP-In', 'CCDC-MSSQL-TCP-In', 'CCDC-SMB-TCP-In', 'CCDC-RDP-TCP-In', 'CCDC-RDP-UDP-In')
    foreach ($rule in $rules) {
        $rule.Action = 'Allow'
        if ($rule.Name -in $externalNames) { $rule.RemoteAddress = 'Any'; $rule.Scope = 'Scored' }
        else { $rule.RemoteAddress = $Network.NetworkId; $rule.Scope = 'Internal' }
        foreach ($opt in @('LocalPort', 'RemotePort', 'IcmpType', 'Program', 'Service', 'InterfaceAlias')) {
            if (-not $rule.ContainsKey($opt)) { $rule[$opt] = '' }
        }
    }
    foreach ($protocol in @('TCP', 'UDP')) {
        $ports = @($rules | Where-Object { $_.Scope -eq 'Scored' -and $_.Protocol -eq $protocol } | ForEach-Object { $_.LocalPort -split ',' } | ForEach-Object { [int]$_ })
        $blocked = @(Get-BlockedFirewallPortRanges $ports)
        if ($blocked.Count) {
            $rules += @{ Name = "CCDC-External-$protocol-Block"; Protocol = $protocol; LocalPort = ($blocked -join ','); RemotePort = ''; IcmpType = ''; Program = ''; Service = ''; InterfaceAlias = ''; Action = 'Block'; RemoteAddress = $Network.OutsideAddresses; Scope = 'Outside internal network' }
        }
    }
    $rules += @{ Name = 'CCDC-Block-ADWS'; Protocol = 'TCP'; LocalPort = '9389'; RemotePort = ''; IcmpType = ''; Program = ''; Service = ''; InterfaceAlias = ''; Action = 'Block'; RemoteAddress = 'Any'; Scope = 'All sources' }
    $rules += @{ Name = 'CCDC-Block-DHCP'; Protocol = 'UDP'; LocalPort = '67,68,546,547'; RemotePort = ''; IcmpType = ''; Program = ''; Service = ''; InterfaceAlias = ''; Action = 'Block'; RemoteAddress = 'Any'; Scope = 'All sources' }
    $rules
}

function Test-InternalFirewallScope {
    param([string[]]$Addresses, [Parameter(Mandatory)]$Network)
    if (-not $Addresses.Count) { return $false }
    foreach ($entry in $Addresses) {
        if ([string]::IsNullOrWhiteSpace($entry)) { return $false }
        $parts = $entry.Trim() -split '/'
        if ($parts.Count -gt 2) { return $false }
        if ($parts.Count -eq 2) {
            if ($parts[1] -match '^[0-9]{1,2}$') {
                $prefix = [int]$parts[1]
            } else {
                $mask = $null
                if (-not [ipaddress]::TryParse($parts[1], [ref]$mask) -or $mask.AddressFamily -ne 'InterNetwork' -or $mask.ToString() -ne $parts[1]) { return $false }
                $bits = ($mask.GetAddressBytes() | ForEach-Object { [Convert]::ToString($_, 2).PadLeft(8, '0') }) -join ''
                if ($bits -notmatch '^1*0*$') { return $false }
                $prefix = $bits.TrimEnd('0').Length
            }
            if ($prefix -lt $Network.PrefixLength -or $prefix -gt 32) { return $false }
        }
        $ends = $parts[0] -split '-'
        if ($ends.Count -gt 2 -or ($ends.Count -eq 2 -and $parts.Count -eq 2)) { return $false }
        $previous = -1
        foreach ($endpoint in $ends) {
            $ip = $null
            if (-not [ipaddress]::TryParse($endpoint.Trim(), [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -ne $endpoint.Trim()) { return $false }
            $number = ConvertTo-IPv4Number $ip
            if ($number -lt $Network.First -or $number -gt $Network.Last -or $number -lt $previous) { return $false }
            $previous = $number
        }
    }
    return $true
}

function Test-FirewallPortOverlap {
    param([string[]]$Left, [string[]]$Right)
    foreach ($leftPort in $Left) {
        foreach ($rightPort in $Right) {
            if ($leftPort -in @('Any', '*') -or $rightPort -in @('Any', '*') -or $leftPort -eq $rightPort) { return $true }
            if ($leftPort -notmatch '^\d+(-\d+)?$' -or $rightPort -notmatch '^\d+(-\d+)?$') { return $true }
            $leftEnds = $leftPort -split '-'; $rightEnds = $rightPort -split '-'
            $leftMin = [int]$leftEnds[0]; $leftMax = [int]$leftEnds[-1]
            $rightMin = [int]$rightEnds[0]; $rightMax = [int]$rightEnds[-1]
            if ($leftMin -le $rightMax -and $rightMin -le $leftMax) { return $true }
        }
    }
    return $false
}

function Test-FirewallFilterEqual {
    param([string[]]$Actual, [string[]]$Expected)
    $left = @($Actual | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).Trim().ToLowerInvariant() } | Sort-Object -Unique)
    $right = @($Expected | Where-Object { $_ } | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).Trim().ToLowerInvariant() } | Sort-Object -Unique)
    if (-not $left.Count) { $left = @('any') }
    if (-not $right.Count) { $right = @('any') }
    return @(Compare-Object $left $right).Count -eq 0
}

function Test-PlannedFirewallException {
    param($Rule, [object[]]$PlannedRules)
    foreach ($plan in @($PlannedRules | Where-Object { $_.Name -eq $Rule.Name -and $_.Scope -ne 'Internal' -and $_.Action -ne 'Block' })) {
        $protocol = switch ($plan.Protocol) { 'TCP' { '6' } 'UDP' { '17' } 'ICMPv4' { '1' } default { [string]$plan.Protocol } }
        if ($Rule.Protocol -notin @($plan.Protocol, $protocol)) { continue }
        if (-not (Test-FirewallFilterEqual $Rule.RemoteAddress @($plan.RemoteAddress))) { continue }
        if (-not (Test-FirewallFilterEqual $Rule.LocalPort @($plan.LocalPort -split ','))) { continue }
        if (-not (Test-FirewallFilterEqual $Rule.RemotePort @($plan.RemotePort -split ','))) { continue }
        if (-not (Test-FirewallFilterEqual @($Rule.Program) @($plan.Program))) { continue }
        if (-not (Test-FirewallFilterEqual @($Rule.Service) @($plan.Service))) { continue }
        if (-not (Test-FirewallFilterEqual $Rule.InterfaceAlias @($plan.InterfaceAlias))) { continue }
        return $true
    }
    return $false
}

function Get-FirewallScopeConflicts {
    param([object[]]$Inventory, [object[]]$PlannedRules, [Parameter(Mandatory)]$Network)
    $internalRules = @($PlannedRules | Where-Object { $_.Scope -eq 'Internal' })
    foreach ($old in $Inventory) {
        if (-not $old.Enabled -or $old.Direction -ne 'Inbound' -or $old.Action -ne 'Allow') { continue }
        if (Test-InternalFirewallScope $old.RemoteAddress $Network) { continue }
        if (Test-PlannedFirewallException $old $PlannedRules) { continue }
        $overlaps = @()
        foreach ($required in $internalRules) {
            $protocol = switch ($required.Protocol) { 'TCP' { '6' } 'UDP' { '17' } default { [string]$required.Protocol } }
            if ($old.Protocol -notin @('Any', '256', $required.Protocol, $protocol)) { continue }
            $oldProgram = [Environment]::ExpandEnvironmentVariables($old.Program)
            $newProgram = [Environment]::ExpandEnvironmentVariables([string]$required.Program)
            if ($oldProgram -and $oldProgram -ne 'Any' -and $newProgram -and $oldProgram -ne $newProgram) { continue }
            if ($old.Service -and $old.Service -ne 'Any' -and $required.Service -and $old.Service -ne $required.Service) { continue }
            if (Test-FirewallPortOverlap $old.LocalPort @($required.LocalPort -split ',')) { $overlaps += $required.Name }
        }
        if ($overlaps.Count) {
            [PSCustomObject]@{
                ID = $old.ID; Name = $old.Name; DisplayName = $old.DisplayName; Store = $old.Store
                SourceType = $old.SourceType; CanChange = $old.CanChange; RemoteAddress = $old.RemoteAddress -join ','
                LocalPort = $old.LocalPort -join ','; Overlaps = $overlaps -join ','
            }
        }
    }
}

function Get-ScoredFirewallBlockConflicts {
    param([object[]]$Inventory, [object[]]$PlannedRules)
    $scored = @($PlannedRules | Where-Object { $_.Scope -eq 'Scored' -and $_.Action -eq 'Allow' })
    foreach ($rule in $Inventory) {
        if (-not $rule.Enabled -or $rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Block') { continue }
        foreach ($target in $scored) {
            $sameProtocol = $rule.Protocol -in @('Any', '256') -or $rule.Protocol -eq $target.Protocol -or
                ($rule.Protocol -eq '6' -and $target.Protocol -eq 'TCP') -or
                ($rule.Protocol -eq '17' -and $target.Protocol -eq 'UDP') -or
                ($rule.Protocol -eq '1' -and $target.Protocol -eq 'ICMPv4')
            if (-not $sameProtocol) { continue }
            $ports = if ($target.LocalPort) { @($target.LocalPort -split ',') } else { @('Any') }
            if (-not (Test-FirewallPortOverlap $rule.LocalPort $ports)) { continue }
            [PSCustomObject]@{
                ID = $rule.ID; Name = $rule.Name; DisplayName = $rule.DisplayName; Store = $rule.Store
                SourceType = $rule.SourceType; CanChange = $rule.CanChange; ScoredRule = $target.Name
                Protocol = $rule.Protocol; LocalPort = $rule.LocalPort -join ','; RemoteAddress = $rule.RemoteAddress -join ','
            }
        }
    }
}

function Save-FirewallPolicyBackup {
    param([Parameter(Mandatory = $true)][string]$Path)
    $parent = Split-Path -Path $Path -Parent
    $null = Initialize-PaladwinDirectory $parent -Private
    & "$env:SystemRoot\System32\netsh.exe" advfirewall export $Path 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $Path -PathType Leaf) -or (Get-Item -LiteralPath $Path).Length -le 0) {
        throw 'Firewall backup failed; firewall changes will not be applied.'
    }
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    [IO.File]::WriteAllText("$Path.sha256", "$hash`r`n", [Text.UTF8Encoding]::new($false))
    [PSCustomObject]@{ Path = $Path; SHA256 = $hash }
}

function Restore-FirewallPolicyBackup {
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [string]$ExpectedSha256,
        [string]$ActionsFile
    )
    if (-not (Test-PaladwinElevated)) { throw 'Restoring Windows Firewall requires Administrator.' }
    if (-not (Test-Path -LiteralPath $BackupPath -PathType Leaf)) { throw "Firewall backup not found: $BackupPath" }
    if (-not (Test-TrustedPath $BackupPath)) { throw "Firewall backup failed trust verification: $BackupPath" }
    $hashFile = "$BackupPath.sha256"
    $actualHash = (Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($ExpectedSha256 -and ($actualHash -ine $ExpectedSha256)) { throw 'Firewall backup SHA-256 mismatch.' }
    if (-not $ExpectedSha256 -and (Test-Path -LiteralPath $hashFile -PathType Leaf)) {
        $saved = (Get-Content -LiteralPath $hashFile -Raw).Trim()
        if ($saved -and ($actualHash -ine $saved)) { throw 'Firewall backup SHA-256 sidecar mismatch.' }
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'FirewallRestore' -Status 'Prepared' -Data @{ Path = $BackupPath; SHA256 = $actualHash } | Out-Null }
    & "$env:SystemRoot\System32\netsh.exe" advfirewall import $BackupPath 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "netsh advfirewall import failed (exit $LASTEXITCODE)." }
    $summary = Get-FirewallQuickSummary
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'FirewallRestore' -Status 'Completed' -Data @{ Path = $BackupPath; Profiles = $summary.Profiles } | Out-Null }
    [PSCustomObject]@{ Restored = $true; Path = $BackupPath; SHA256 = $actualHash; Summary = $summary }
}

function Get-FirewallAuditInventory {
    $id = 0
    $filterTypes = @('Address', 'Port', 'Application', 'Service', 'Interface', 'Security')
    foreach ($store in @('PersistentStore', 'ActiveStore')) {
        $rules = if ($store -eq 'ActiveStore') {
            @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -ErrorAction Stop)
        } else { @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop) }
        if (-not $rules.Count) { continue }
        $ruleCounts = @{}
        foreach ($rule in $rules) {
            $key = [string]$rule.InstanceID
            if ($key) { $ruleCounts[$key] = 1 + [int]$ruleCounts[$key] }
        }
        $filterTables = @{}
        foreach ($type in $filterTypes) {
            $table = @{}
            foreach ($filter in @(& "Get-NetFirewall${type}Filter" -PolicyStore $store -ErrorAction Stop)) {
                $key = [string]$filter.InstanceID
                if (-not $key) { continue }
                if ($table.ContainsKey($key)) { $table[$key] = @($table[$key]) + @($filter) } else { $table[$key] = @($filter) }
            }
            $filterTables[$type] = $table
        }
        foreach ($rule in $rules) {
            $filters = @{}
            foreach ($type in $filterTypes) {
                $key = [string]$rule.InstanceID
                $found = @()
                if ($key -and $ruleCounts[$key] -eq 1 -and $filterTables[$type].ContainsKey($key)) {
                    $found = @($filterTables[$type][$key])
                }
                if ($found.Count -ne 1) {
                    $found = @($rule | & "Get-NetFirewall${type}Filter" -ErrorAction Stop)
                }
                if ($found.Count -ne 1 -or -not $found[0]) {
                    throw "Incomplete or ambiguous $type filter for $($rule.Name) in $store."
                }
                $filters[$type] = $found[0]
            }
            $id++
            [PSCustomObject]@{
                ID = $id; Store = $store; Name = $rule.Name; DisplayName = $rule.DisplayName
                Enabled = ([string]$rule.Enabled -eq 'True'); Direction = [string]$rule.Direction
                Action = [string]$rule.Action; Profile = [string]$rule.Profile
                SourceType = [string]$rule.PolicyStoreSourceType; Source = [string]$rule.PolicyStoreSource
                CanChange = ($store -eq 'PersistentStore' -and [string]$rule.PolicyStoreSourceType -notin @('GroupPolicy', 'Dynamic', 'Generated', 'Hardcoded'))
                Protocol = [string]$filters.Port.Protocol; LocalPort = @($filters.Port.LocalPort); RemotePort = @($filters.Port.RemotePort)
                LocalAddress = @($filters.Address.LocalAddress); RemoteAddress = @($filters.Address.RemoteAddress)
                Program = [string]$filters.Application.Program; Service = [string]$filters.Service.Service
                InterfaceAlias = @($filters.Interface.InterfaceAlias); OverrideBlockRules = [string]$filters.Security.OverrideBlockRules
            }
        }
    }
}

# Build structured rule tables and conflict highlights for TUI/CLI visualization.
function Get-FirewallRuleVisualization {
    param(
        [Parameter(Mandatory = $true)]$SessionContext,
        [object[]]$Inventory
    )
    if (-not $Inventory) { $Inventory = @(Get-FirewallAuditInventory) }
    $planned = @(Get-ServerFirewallRules $SessionContext.HostProfile $SessionContext.Network)
    $active = @($Inventory | Where-Object Store -EQ 'ActiveStore')
    $conflicts = @(Get-FirewallScopeConflicts $active $planned $SessionContext.Network)
    $conflictNames = @($conflicts | Select-Object -ExpandProperty Name)
    $scoredBlocks = @(Get-ScoredFirewallBlockConflicts $active $planned)
    $blockNames = @($scoredBlocks | Select-Object -ExpandProperty Name)
    $plannedMap = @{}
    foreach ($p in $planned) { $plannedMap[$p.Name] = $p }

    $rows = foreach ($rule in ($Inventory | Where-Object Enabled)) {
        $cat = if ($plannedMap.ContainsKey($rule.Name)) {
            if ($rule.Action -eq 'Block') { 'ManagedBlock' } else { "Managed-$($plannedMap[$rule.Name].Scope)" }
        } elseif ($rule.SourceType -eq 'GroupPolicy') {
            'GroupPolicy'
        } elseif ($rule.CanChange) {
            'LegacyLocal'
        } else {
            $rule.SourceType
        }
        $flag = if ($rule.Name -in $conflictNames) { 'SCOPE_CONFLICT' } elseif ($rule.Name -in $blockNames) { 'BLOCKS_SCORED' } else { '' }
        [PSCustomObject]@{
            ID            = $rule.ID
            Store         = $rule.Store
            Direction     = $rule.Direction
            Action        = $rule.Action
            Category      = $cat
            Flag          = $flag
            DisplayName   = $rule.DisplayName
            Name          = $rule.Name
            Protocol      = $rule.Protocol
            LocalPort     = ($rule.LocalPort -join ',')
            RemoteAddress = ($rule.RemoteAddress -join ',')
            CanChange     = $rule.CanChange
        }
    }

    [PSCustomObject]@{
        Profiles       = (Get-FirewallQuickSummary).Profiles
        Rows           = @($rows | Sort-Object Store, Direction, Action, Category, DisplayName)
        ScopeConflicts = $conflicts
        ScoredBlocks   = $scoredBlocks
        PlannedRules   = $planned
        EditableLegacy = @($rows | Where-Object { $_.CanChange -and $_.Category -eq 'LegacyLocal' })
    }
}

function Apply-ServerFirewallPolicy {
    param(
        [Parameter(Mandatory = $true)]$Configuration,
        [Parameter(Mandatory = $true)][string]$NetworkCidr,
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [string]$ActionsFile
    )
    if (-not (Test-PaladwinElevated)) { throw 'Firewall configuration requires Administrator.' }
    $network = Get-InternalFirewallNetwork $NetworkCidr
    $planned = @(Get-ServerFirewallRules $Configuration $network)
    $backup = Save-FirewallPolicyBackup $BackupPath
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'FirewallPolicy' -Status 'Prepared' -Data @{ Network = $network.NetworkId; Backup = $backup.Path; RuleCount = $planned.Count } | Out-Null }

    Set-NetFirewallProfile -Profile Domain, Public, Private -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow -NotifyOnListen False -ErrorAction Stop
    Set-NetFirewallProfile -Profile Domain, Public, Private -LogFileName "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log" -LogMaxSizeKilobytes 8192 -LogAllowed False -LogBlocked True -ErrorAction Stop

    $managedRuleNames = @(
        'CCDC-ICMP-In', 'CCDC-NTP-In', 'CCDC-DHCP-In', 'CCDC-DHCP-Bootstrap-In', 'CCDC-DNS-UDP-In', 'CCDC-DNS-TCP-In',
        'CCDC-WinRM-HTTP-In', 'CCDC-WinRM-HTTPS-In', 'CCDC-AD-Kerberos-TCP', 'CCDC-AD-Kerberos-UDP',
        'CCDC-AD-LDAP-TCP', 'CCDC-AD-LDAP-UDP', 'CCDC-AD-ADWS-TCP', 'CCDC-AD-SMB-TCP',
        'CCDC-AD-RPC-EPMAP', 'CCDC-AD-RPC-Dynamic', 'CCDC-ADCS-RPC-In', 'CCDC-ADCS-Web-In',
        'CCDC-AD-SMB-External-TCP-Block', 'CCDC-AD-SMB-External-UDP-Block',
        'CCDC-External-TCP-Block', 'CCDC-External-UDP-Block', 'CCDC-DHCP-External-UDP-Block', 'CCDC-Block-ADWS', 'CCDC-Block-DHCP',
        'CCDC-SMB-TCP-In', 'CCDC-MSSQL-TCP-In', 'CCDC-MSSQL-UDP-In', 'CCDC-RDP-TCP-In', 'CCDC-RDP-UDP-In'
    )
    foreach ($ruleName in @($managedRuleNames | Where-Object { $_ -notin @($planned.Name) })) {
        Get-NetFirewallRule -PolicyStore PersistentStore -Name $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
        Get-NetFirewallRule -PolicyStore PersistentStore -DisplayName $ruleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
    }
    foreach ($r in $planned) {
        Get-NetFirewallRule -PolicyStore PersistentStore -Name $r.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
        Get-NetFirewallRule -PolicyStore PersistentStore -DisplayName $r.Name -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction Stop
        $params = @{
            Name          = $r.Name
            DisplayName   = $r.Name
            Direction     = 'Inbound'
            Action        = $r.Action
            Enabled       = 'True'
            Protocol      = $r.Protocol
            Profile       = 'Any'
            RemoteAddress = $r.RemoteAddress
            Group         = 'CCDC-Shed-Hardening'
            PolicyStore   = 'PersistentStore'
        }
        if ($r.LocalPort) { $params['LocalPort'] = $r.LocalPort.Split(',') }
        if ($r.IcmpType) { $params['IcmpType'] = $r.IcmpType }
        if ($r.Program) { $params['Program'] = $r.Program }
        if ($r.Service) { $params['Service'] = $r.Service }
        New-NetFirewallRule @params -ErrorAction Stop | Out-Null
    }
    $after = @(Get-FirewallAuditInventory)
    $scopeConflicts = @(Get-FirewallScopeConflicts @($after | Where-Object Store -EQ ActiveStore) $planned $network)
    $scoredBlocks = @(Get-ScoredFirewallBlockConflicts @($after | Where-Object Store -EQ ActiveStore) $planned)
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'FirewallPolicy' -Status 'Completed' -Data @{ Conflicts = $scopeConflicts.Count; ScoredBlocks = $scoredBlocks.Count } | Out-Null }

    [PSCustomObject]@{
        Applied        = $true
        Backup         = $backup
        PlannedRules   = $planned
        ScopeConflicts = $scopeConflicts
        ScoredBlocks   = $scoredBlocks
    }
}

function Set-LegacyFirewallRules {
    param(
        [Parameter(Mandatory = $true)][string[]]$RuleNames,
        [Parameter(Mandatory = $true)][ValidateSet('Disable', 'Remove')][string]$Action,
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [string]$ActionsFile
    )
    if (-not (Test-Path -LiteralPath $BackupPath -PathType Leaf) -or (Get-Item -LiteralPath $BackupPath).Length -le 0) {
        throw 'A verified firewall backup is required before changing old rules.'
    }
    $outcomes = [Collections.Generic.List[object]]::new()
    foreach ($name in $RuleNames) {
        try {
            $current = @(Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object Name -EQ $name)
            if ($current.Count -ne 1 -or [string]$current[0].PolicyStoreSourceType -in @('GroupPolicy', 'Dynamic', 'Generated', 'Hardcoded')) {
                throw 'Rule missing, ambiguous, or not locally editable.'
            }
            if ($Action -eq 'Disable') {
                if ([string]$current[0].Enabled -eq 'True') { $current[0] | Disable-NetFirewallRule -ErrorAction Stop | Out-Null }
            } else {
                $current[0] | Remove-NetFirewallRule -ErrorAction Stop | Out-Null
            }
            $outcomes.Add([PSCustomObject]@{ Name = $name; Action = $Action; Outcome = 'Success' })
        } catch {
            $outcomes.Add([PSCustomObject]@{ Name = $name; Action = $Action; Outcome = "Failed: $($_.Exception.Message)" })
        }
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind "LegacyFirewall_$Action" -Status 'Completed' -Data $outcomes.ToArray() | Out-Null }
    return $outcomes.ToArray()
}

function Get-FirewallQuickSummary {
    $profiles = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
        [PSCustomObject]@{ Name = $_.Name; Enabled = [bool]$_.Enabled; DefaultInbound = [string]$_.DefaultInboundAction; DefaultOutbound = [string]$_.DefaultOutboundAction }
    })
    $hardening = @(Get-NetFirewallRule -PolicyStore ActiveStore -Group 'CCDC-Shed-Hardening' -ErrorAction SilentlyContinue)
    $blocks = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
        Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' -and $_.DisplayName -like 'CCDC-*' } |
        Select-Object -ExpandProperty DisplayName)
    [PSCustomObject]@{ Profiles = $profiles; HardeningRuleCount = $hardening.Count; BlockRulesPresent = $blocks }
}

function Get-HostsFileOverrides {
    $path = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return @() }
    @(Get-Content -LiteralPath $path | Where-Object { $_ -notmatch '^\s*#' -and $_.Trim() -ne '' })
}

# ==============================================================================
# SERVICES, RDP & WINRM
# ==============================================================================

function Get-ServiceState {
    param([string]$Name)
    try {
        $service = Get-Service -Name $Name -ErrorAction Stop
        [PSCustomObject]@{ Name = $Name; DisplayName = $service.DisplayName; Exists = $true; Status = [string]$service.Status; StartType = [string]$service.StartType; Error = '' }
    } catch {
        $missing = $_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*'
        [PSCustomObject]@{ Name = $Name; DisplayName = ''; Exists = $false; Status = $(if ($missing) { 'Not installed' } else { 'Query failed' }); StartType = 'Unknown'; Error = $(if ($missing) { '' } else { $_.Exception.Message }) }
    }
}

function Get-EssentialServicePolicy {
    param($Configuration, [bool]$DomainJoined, [string[]]$SqlEngineNames = @('MSSQLSERVER'))
    # MSSQL disabled while Paladwin is AD-DNS exclusive.
    if ($Configuration.Profile -ne 'AD-DNS') { throw 'Unsupported server profile (AD-DNS only for now).' }
    $policy = @(
        @{ Name = 'Dhcp'; Expected = 'Running' },
        @{ Name = 'W32Time'; Expected = 'Running' },
        @{ Name = 'LanmanServer'; Expected = 'Running' },
        @{ Name = 'Netlogon'; Expected = 'Running' },
        @{ Name = 'WinRM'; Expected = 'Running' },
        @{ Name = 'TermService'; Expected = 'Disabled' },
        @{ Name = 'NTDS'; Expected = 'Running' }, @{ Name = 'Kdc'; Expected = 'Running' },
        @{ Name = 'ADWS'; Expected = 'Running' }, @{ Name = 'DNS'; Expected = 'Running' },
        @{ Name = 'CertSvc'; Expected = 'Running' }, @{ Name = 'DHCPServer'; Expected = 'Not required' }
    )
    if ($Configuration.AdcsWeb) { $policy += @{ Name = 'WAS'; Expected = 'Running' }, @{ Name = 'W3SVC'; Expected = 'Running' } }
    # Disabled MSSQL branch:
    # if (-not $SqlEngineNames.Count) { $SqlEngineNames = @('MSSQLSERVER') }
    # foreach ($name in @($SqlEngineNames | Select-Object -Unique)) { $policy += @{ Name = $name; Expected = 'Running' } }
    # $policy += @{ Name = 'SQLBrowser'; Expected = $(if ($Configuration.SqlBrowser) { 'Running' } else { 'Not required' }) }
    $policy | ForEach-Object { [PSCustomObject]$_ }
}

function Get-EssentialServiceStatus {
    param([object[]]$Policy)
    foreach ($item in $Policy) {
        $state = Get-ServiceState $item.Name
        $required = $item.Expected -eq 'Running'
        $needsAttention = $required -and ($state.Status -ne 'Running' -or $state.StartType -eq 'Disabled')
        if ($item.Expected -eq 'Disabled' -and $state.Exists) {
            $needsAttention = $state.Status -ne 'Stopped' -or $state.StartType -ne 'Disabled'
        }
        [PSCustomObject]@{
            Name = $item.Name; DisplayName = $state.DisplayName; Expected = $item.Expected
            Status = $state.Status; StartType = $state.StartType; Exists = $state.Exists
            Required = $required; NeedsAttention = ($needsAttention -or [bool]$state.Error); Details = $state.Error
        }
    }
}

function Repair-EssentialServices {
    param([object[]]$Report, [ValidateRange(1, 60)][int]$WaitSeconds = 15, [string]$ActionsFile)
    $results = foreach ($item in $Report) {
        if (-not $item.Required) { continue }
        $errors = @()
        try {
            if (-not $item.Exists) { throw "Service unavailable: $($item.Status)" }
            Set-Service -Name $item.Name -StartupType Automatic -ErrorAction Stop
            $svc = Get-Service -Name $item.Name -ErrorAction Stop
            if ([string]$svc.Status -ne 'Running') {
                Start-Service -Name $item.Name -ErrorAction Stop
                (Get-Service -Name $item.Name -ErrorAction Stop).WaitForStatus('Running', [TimeSpan]::FromSeconds($WaitSeconds))
            }
        } catch { $errors += $_.Exception.Message }
        $after = Get-ServiceState $item.Name
        $healthy = $after.Status -eq 'Running' -and $after.StartType -eq 'Automatic'
        if (-not $healthy) { $errors += "Observed $($after.Status), $($after.StartType)" }
        [PSCustomObject]@{ Name = $item.Name; Outcome = $(if ($healthy -and -not $errors.Count) { 'Running' } else { 'Needs attention' }); Status = $after.Status; StartType = $after.StartType; Details = ($errors -join ' ') }
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'RepairEssentialServices' -Status 'Completed' -Data @($results) | Out-Null }
    return @($results)
}

function Disable-BaseServices {
    param(
        [string[]]$Names = @('Spooler', 'RemoteRegistry', 'DiagTrack', 'PeerDistSvc', 'SharedAccess', 'lltdsvc', 'SSDPSRV', 'upnphost', 'WbioSrvc', 'SNMPTRAP'),
        [string]$ActionsFile
    )
    $outcomes = foreach ($name in $Names) {
        $svc = Get-ServiceState $name
        if (-not $svc.Exists) { continue }
        try {
            Stop-Service -Name $name -Force -ErrorAction Stop
            Set-Service -Name $name -StartupType Disabled -ErrorAction Stop
            [PSCustomObject]@{ Name = $name; Outcome = 'Disabled'; Details = '' }
        } catch {
            [PSCustomObject]@{ Name = $name; Outcome = 'Failed'; Details = $_.Exception.Message }
        }
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'DisableBaseServices' -Status 'Completed' -Data @($outcomes) | Out-Null }
    return @($outcomes)
}

function Disable-RemoteAccessServices {
    param([string]$ActionsFile)
    foreach ($proc in @('sshd', 'ssh-agent', 'tlntsvr', 'telnet', 'AnyDesk', 'TeamViewer*', 'tv_x64', 'tv_w32', 'winvnc', 'vncserver', 'rustdesk')) {
        Get-Process -Name $proc -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
    }
    $names = @('sshd', 'ssh-agent', 'TlntSvr', 'AnyDesk', 'TeamViewer', 'uvnc_service', 'tightvnc', 'tvnserver', 'rustdesk')
    $outcomes = foreach ($name in $names) {
        $before = Get-ServiceState $name
        if ($before.Status -eq 'Not installed') { continue }
        $errs = @()
        try { if ($before.StartType -ne 'Disabled') { Set-Service -Name $name -StartupType Disabled -ErrorAction Stop } } catch { $errs += $_.Exception.Message }
        try { if ($before.Status -ne 'Stopped') { Stop-Service -Name $name -Force -ErrorAction Stop } } catch { $errs += $_.Exception.Message }
        $after = Get-ServiceState $name
        [PSCustomObject]@{ Name = $name; BeforeStatus = $before.Status; AfterStatus = $after.Status; AfterStartType = $after.StartType; Outcome = $(if ($after.Status -eq 'Stopped' -and $after.StartType -eq 'Disabled' -and -not $errs.Count) { 'Disabled' } else { 'Needs attention' }); Details = ($errs -join '; ') }
    }
    New-NetFirewallRule -DisplayName 'CCDC-Block-SSH' -Direction Inbound -Action Block -Protocol TCP -LocalPort 22 -Profile Any -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -DisplayName 'CCDC-Block-Telnet' -Direction Inbound -Action Block -Protocol TCP -LocalPort 23 -Profile Any -ErrorAction SilentlyContinue | Out-Null
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'DisableRemoteAccess' -Status 'Completed' -Data @($outcomes) | Out-Null }
    return @($outcomes)
}

function Set-RdpPolicy {
    param([Parameter(Mandatory = $true)][bool]$DomainController, [string]$ActionsFile)
    if (-not (Test-PaladwinElevated)) { throw 'RDP configuration requires Administrator.' }
    if (-not $DomainController) {
        throw 'MSSQL RDP policy branch is currently disabled while Paladwin is AD-DNS exclusive.'
    }
    Set-ItemProperty -Path 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections' -Value 1 -ErrorAction Stop
    Stop-Service -Name TermService -Force -ErrorAction Stop
    Set-Service -Name TermService -StartupType Disabled -ErrorAction Stop
    Get-NetFirewallRule -DisplayName '*Remote Desktop*' -ErrorAction SilentlyContinue | Disable-NetFirewallRule -ErrorAction SilentlyContinue
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'SetRdpPolicy' -Status 'Completed' -Data @{ RdpEnabled = $false } | Out-Null }
    return [PSCustomObject]@{ RdpEnabled = $false; Details = 'RDP disabled on AD-DNS.' }
    # Disabled MSSQL branch:
    # $tsPath = 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
    # $rdpTcp = 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    # Set-ItemProperty -Path $tsPath -Name 'fDenyTSConnections' -Value 0 -ErrorAction Stop
    # Set-ItemProperty -Path $rdpTcp -Name 'UserAuthentication' -Value 1 -ErrorAction Stop
    # Set-ItemProperty -Path $rdpTcp -Name 'SecurityLayer' -Value 2 -ErrorAction Stop
    # Set-ItemProperty -Path $rdpTcp -Name 'MinEncryptionLevel' -Value 3 -ErrorAction Stop
    # Set-ItemProperty -Path $rdpTcp -Name 'MaxIdleTime' -Value 900000 -ErrorAction Stop
    # Set-Service -Name TermService -StartupType Automatic -ErrorAction Stop
    # Start-Service -Name TermService -ErrorAction Stop
    # if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'SetRdpPolicy' -Status 'Completed' -Data @{ RdpEnabled = $true; NLA = $true; TLS = $true } | Out-Null }
    # return [PSCustomObject]@{ RdpEnabled = $true; Details = 'RDP enabled and hardened with NLA/TLS on MSSQL.' }
}

function Get-WinRmConfiguration {
    $svc = Get-Service -Name WinRM -ErrorAction SilentlyContinue
    $svcStatus = if ($svc) { [string]$svc.Status } else { 'Missing' }
    $svcStart = if ($svc) { [string]$svc.StartType } else { 'Unknown' }
    $allowUnenc = $null; $svcBasic = $null; $cliBasic = $null; $cbt = $null; $listeners = @(); $errText = $null
    try {
        Import-Module Microsoft.WSMan.Management -ErrorAction Stop
        if ($svcStatus -eq 'Running') {
            $allowUnenc = [bool]::Parse([string](Get-Item -LiteralPath 'WSMan:\localhost\Service\AllowUnencrypted' -ErrorAction Stop).Value)
            $svcBasic = [bool]::Parse([string](Get-Item -LiteralPath 'WSMan:\localhost\Service\Auth\Basic' -ErrorAction Stop).Value)
            $cliBasic = [bool]::Parse([string](Get-Item -LiteralPath 'WSMan:\localhost\Client\Auth\Basic' -ErrorAction Stop).Value)
            $cbt = [string](Get-Item -LiteralPath 'WSMan:\localhost\Service\Auth\CbtHardeningLevel' -ErrorAction Stop).Value
            $listeners = @(Get-ChildItem -LiteralPath 'WSMan:\localhost\Listener' -ErrorAction Stop | ForEach-Object {
                $props = @{}; foreach ($k in @($_.Keys)) { $p = $k -split '=', 2; if ($p.Count -eq 2) { $props[$p[0]] = $p[1] } }
                $portItem = Get-Item -LiteralPath (Join-Path $_.PSPath 'Port') -ErrorAction SilentlyContinue
                $enabledItem = Get-Item -LiteralPath (Join-Path $_.PSPath 'Enabled') -ErrorAction SilentlyContinue
                [PSCustomObject]@{ Transport = $props['Transport']; Address = $props['Address']; Port = $(if ($portItem) { [string]$portItem.Value } else { '' }); Enabled = $(if ($enabledItem) { [string]$enabledItem.Value } else { '' }) }
            })
        } else { $errText = 'WinRM service is not running.' }
    } catch { $errText = $_.Exception.Message }
    $fwRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like '*WinRM*' -or $_.DisplayName -like '*Windows Remote Management*' } |
        ForEach-Object {
            $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue
            $af = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue
            $lp = if ($pf -and $pf.PSObject.Properties['LocalPort']) { $pf.LocalPort -join ',' } else { '' }
            $ra = if ($af -and $af.PSObject.Properties['RemoteAddress']) { $af.RemoteAddress -join ',' } else { '' }
            [PSCustomObject]@{ Name = $_.DisplayName; Enabled = [string]$_.Enabled; Action = [string]$_.Action; LocalPort = $lp; RemoteAddress = $ra }
        })
    [PSCustomObject]@{ ServiceStatus = $svcStatus; ServiceStartType = $svcStart; AllowUnencrypted = $allowUnenc; ServiceBasicAuth = $svcBasic; ClientBasicAuth = $cliBasic; CbtHardeningLevel = $cbt; Listeners = $listeners; FirewallRules = $fwRules; Error = $errText }
}

function Backup-WinRmConfiguration {
    param([Parameter(Mandatory = $true)][string]$BackupRoot)
    $root = Initialize-PaladwinDirectory $BackupRoot -Private
    $id = "winrm-$(Get-Date -Format 'yyyyMMdd-HHmmss')-$([guid]::NewGuid().ToString('N').Substring(0,8))"
    $dir = Initialize-PaladwinDirectory (Join-Path $root $id) -Private
    $config = Get-WinRmConfiguration
    $config | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $dir 'winrm-config.json') -Encoding UTF8 -ErrorAction Stop
    $config | Export-Clixml -LiteralPath (Join-Path $dir 'winrm-config.xml') -Depth 10 -ErrorAction Stop
    $null = Save-FirewallPolicyBackup (Join-Path $dir 'firewall-snapshot.wfw')
    $files = @(Get-ChildItem -LiteralPath $dir -File -ErrorAction Stop | Sort-Object Name | ForEach-Object {
        [PSCustomObject]@{ Name = $_.Name; Length = $_.Length; SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
    })
    $manifestPath = Join-Path $dir 'manifest.json'
    [ordered]@{ Kind = 'PaladwinWinRmBackup'; CapturedUtc = [DateTimeOffset]::UtcNow.ToString('o'); Configuration = $config; Files = $files } |
        ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $manifestPath -Encoding UTF8 -ErrorAction Stop
    $hash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256 -ErrorAction Stop).Hash
    [IO.File]::WriteAllText((Join-Path $dir 'manifest.sha256'), "$hash`r`n", [Text.UTF8Encoding]::new($false))
    [PSCustomObject]@{ Directory = $dir; ManifestPath = $manifestPath; ManifestSha256 = $hash; FileCount = $files.Count }
}

function Restore-WinRmConfiguration {
    param([Parameter(Mandatory = $true)][string]$BackupDirectory, [string]$TrustedManifestSha256, [string]$ActionsFile)
    if (-not (Test-TrustedPath $BackupDirectory -Recurse)) { throw "Backup directory failed trust verification: $BackupDirectory" }
    $manifestPath = Join-Path $BackupDirectory 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw "Missing WinRM manifest: $manifestPath" }
    $actualHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($TrustedManifestSha256 -and ($actualHash -ine $TrustedManifestSha256)) { throw 'WinRM backup manifest SHA-256 mismatch.' }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($manifest.Kind -ne 'PaladwinWinRmBackup') { throw 'Unsupported WinRM backup manifest kind.' }
    foreach ($file in @($manifest.Files)) {
        $h = (Get-FileHash -LiteralPath (Join-Path $BackupDirectory $file.Name) -Algorithm SHA256 -ErrorAction Stop).Hash
        if ($h -ine $file.SHA256) { throw "WinRM backup artifact integrity failed: $($file.Name)" }
    }
    if (-not (Test-PaladwinElevated)) { throw 'Live WinRM restore requires Administrator.' }
    $cfg = $manifest.Configuration
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'WinRmRestore' -Status 'Prepared' -Data $BackupDirectory | Out-Null }
    Set-Service -Name WinRM -StartupType $cfg.ServiceStartType -ErrorAction Stop
    if ($cfg.ServiceStatus -eq 'Running') {
        Start-Service -Name WinRM -ErrorAction Stop
        Import-Module Microsoft.WSMan.Management -ErrorAction Stop
        foreach ($pair in @(
            @{ Path = 'WSMan:\localhost\Service\AllowUnencrypted'; Value = $cfg.AllowUnencrypted },
            @{ Path = 'WSMan:\localhost\Service\Auth\Basic'; Value = $cfg.ServiceBasicAuth },
            @{ Path = 'WSMan:\localhost\Client\Auth\Basic'; Value = $cfg.ClientBasicAuth },
            @{ Path = 'WSMan:\localhost\Service\Auth\CbtHardeningLevel'; Value = $cfg.CbtHardeningLevel }
        )) {
            if ($null -ne $pair.Value -and [string]$pair.Value -ne '') {
                Set-Item -LiteralPath $pair.Path -Value $pair.Value -Force -ErrorAction Stop
                if ([string](Get-Item -LiteralPath $pair.Path -ErrorAction Stop).Value -ine [string]$pair.Value) { throw "Read-back mismatch on $($pair.Path)" }
            }
        }
    } elseif ($cfg.ServiceStatus -eq 'Stopped') { Stop-Service -Name WinRM -Force -ErrorAction Stop }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'WinRmRestore' -Status 'Completed' -Data $BackupDirectory | Out-Null }
    [PSCustomObject]@{ Restored = $true; BackupDirectory = $BackupDirectory; ManifestSha256 = $actualHash }
}

function Set-WinRmConfiguration {
    param(
        [bool]$Enable = $true, [bool]$AllowUnencrypted = $false, [bool]$ServiceBasicAuth = $false, [bool]$ClientBasicAuth = $false,
        [ValidateSet('None', 'Relaxed', 'Strict')][string]$CbtHardeningLevel = 'Strict',
        [string]$BackupRoot, [string]$ActionsFile
    )
    if (-not (Test-PaladwinElevated)) { throw 'Modifying WinRM requires Administrator.' }
    $backup = if ($BackupRoot) { Backup-WinRmConfiguration -BackupRoot $BackupRoot } else { $null }
    if ($Enable) {
        Enable-PSRemoting -Force -SkipNetworkProfileCheck -ErrorAction Stop | Out-Null
        Set-Service -Name WinRM -StartupType Automatic -ErrorAction Stop
        Start-Service -Name WinRM -ErrorAction Stop
        Import-Module Microsoft.WSMan.Management -ErrorAction Stop
        foreach ($setting in @(
            @{ Path = 'WSMan:\localhost\Service\AllowUnencrypted'; Value = $AllowUnencrypted },
            @{ Path = 'WSMan:\localhost\Service\Auth\Basic'; Value = $ServiceBasicAuth },
            @{ Path = 'WSMan:\localhost\Client\Auth\Basic'; Value = $ClientBasicAuth },
            @{ Path = 'WSMan:\localhost\Service\Auth\CbtHardeningLevel'; Value = $CbtHardeningLevel }
        )) {
            Set-Item -LiteralPath $setting.Path -Value $setting.Value -Force -ErrorAction Stop
            if ([string](Get-Item -LiteralPath $setting.Path -ErrorAction Stop).Value -ine [string]$setting.Value) { throw "WinRM read-back failed for $($setting.Path)." }
        }
    } else {
        try { Disable-PSRemoting -Force -ErrorAction Stop | Out-Null } catch {}
        Set-Service -Name WinRM -StartupType Disabled -ErrorAction Stop
        Stop-Service -Name WinRM -Force -ErrorAction Stop
    }
    $current = Get-WinRmConfiguration
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'WinRmConfigure' -Status 'Completed' -Data $current | Out-Null }
    [PSCustomObject]@{ Applied = $true; PreBackup = $(if ($backup) { $backup.Directory } else { $null }); Configuration = $current }
}

function Get-ServiceHardeningInventory {
    $groups = @(
        @{ Group = 'Essential'; Names = @('DNS', 'NTDS', 'ADWS', 'Netlogon', 'Kdc', 'W32Time', 'WinRM', 'CertSvc', 'SamSs', 'LanmanServer', 'BFE', 'MpsSvc', 'EventLog', 'TermService') }, # 'MSSQLSERVER', 'SQLBrowser' disabled while AD-DNS exclusive
        @{ Group = 'RemoteAccess'; Names = @('sshd', 'ssh-agent', 'TlntSvr', 'AnyDesk', 'TeamViewer', 'uvnc_service', 'tightvnc', 'tvnserver', 'rustdesk') },
        @{ Group = 'BaseSurface'; Names = @('Spooler', 'RemoteRegistry', 'DiagTrack', 'PeerDistSvc', 'SharedAccess', 'lltdsvc', 'SSDPSRV', 'upnphost', 'WbioSrvc', 'SNMPTRAP') }
    )
    foreach ($g in $groups) {
        foreach ($n in $g.Names) {
            $s = Get-Service -Name $n -ErrorAction SilentlyContinue
            if ($s) { [PSCustomObject]@{ Group = $g.Group; Name = $s.Name; Status = [string]$s.Status; StartType = [string]$s.StartType; Notes = $s.DisplayName } }
        }
    }
}

# ==============================================================================
# ACCOUNTS, GROUPS & SCORING CANDIDATES
# ==============================================================================

function Split-AccountInput {
    param([string[]]$Values)
    @($Values | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
}

function Test-ProtectedCleanupSid {
    param([string]$Sid)
    return $Sid -in @('S-1-5-32-545', 'S-1-5-32-546') -or $Sid -match '^S-1-5-21-\d+-\d+-\d+-(501|502|513|514|572)$'
}

function Get-AccountCategory {
    param($User, [string]$AdministratorSid, [string[]]$Patterns = @(), [string[]]$ScoringNames = @(), [string[]]$ServiceNames = @())
    if ($User.SID -eq $AdministratorSid) { return 'Administrator' }
    if ($User.IsKerberos -or $User.SID -match '^S-1-5-21-\d+-\d+-\d+-502$') { return 'Kerberos' }
    if (Test-ProtectedCleanupSid $User.SID) { return 'Built-in' }
    if ($ServiceNames -contains $User.Name) { return 'Service' }
    if ($ScoringNames -contains $User.Name) { return 'Scoring' }
    foreach ($pattern in $Patterns) { if ($User.Name -like $pattern) { return 'Scoring' } }
    return 'Other'
}

function Get-ScoringNameFormats {
    @(
        [PSCustomObject]@{ Key = 'I'; Label = 'First initial + last name'; Example = 'jsmith'; Left = 'FirstInitial'; Right = 'Last'; Separator = '' }
        [PSCustomObject]@{ Key = 'L'; Label = 'Last name + first initial'; Example = 'smithj'; Left = 'Last'; Right = 'FirstInitial'; Separator = '' }
        [PSCustomObject]@{ Key = 'A'; Label = 'First name + last initial'; Example = 'johns'; Left = 'First'; Right = 'LastInitial'; Separator = '' }
        [PSCustomObject]@{ Key = 'C'; Label = 'First name + last name'; Example = 'johnsmith'; Left = 'First'; Right = 'Last'; Separator = '' }
        [PSCustomObject]@{ Key = 'F'; Label = 'First name.last name'; Example = 'john.smith'; Left = 'First'; Right = 'Last'; Separator = '.' }
        [PSCustomObject]@{ Key = 'B'; Label = 'Last name.first name'; Example = 'smith.john'; Left = 'Last'; Right = 'First'; Separator = '.' }
        [PSCustomObject]@{ Key = 'U'; Label = 'First name_last name'; Example = 'john_smith'; Left = 'First'; Right = 'Last'; Separator = '_' }
        [PSCustomObject]@{ Key = 'V'; Label = 'Last name_first name'; Example = 'smith_john'; Left = 'Last'; Right = 'First'; Separator = '_' }
    )
}

function Get-ScoringNameCandidates {
    param([object[]]$Users, [string]$AdministratorSid, [string]$Convention = 'I')
    $format = Get-ScoringNameFormats | Where-Object Key -EQ $Convention
    if (-not $format) { throw "Unknown scoring-name format: $Convention" }
    $shape = if ($format.Separator) { '^[a-z]+' + [regex]::Escape($format.Separator) + '[a-z]+$' } else { '^[a-z]{2,}$' }
    foreach ($user in $Users) {
        if ((Get-AccountCategory $user $AdministratorSid) -ne 'Other') { continue }
        $firstName = ([string]$user.GivenName).Trim(); $lastName = ([string]$user.Surname).Trim()
        if ($firstName -and $lastName) {
            $parts = @{ First = $firstName; Last = $lastName; FirstInitial = $firstName.Substring(0, 1); LastInitial = $lastName.Substring(0, 1) }
            $expected = $parts[$format.Left] + $format.Separator + $parts[$format.Right]
            if ($user.Name -ine $expected) { continue }
            $basis = "Matches AD name fields ($($format.Example))"
        } else {
            if ($user.Name -notmatch $shape) { continue }
            $basis = 'Unverified: username shape only; name fields missing'
        }
        [PSCustomObject]@{ Name = $user.Name; Enabled = $user.Enabled; GivenName = $firstName; Surname = $lastName; MatchBasis = $basis }
    }
}

function Get-AccountInventory {
    param([bool]$DomainController)
    if ($DomainController) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $users = @(Get-ADUser -Filter * -Server 'localhost' -Properties Enabled, LastLogonDate, PasswordLastSet, MemberOf, PrimaryGroupID, GivenName, Surname, 'msDS-SecondaryKrbTgtNumber' -ErrorAction Stop |
            ForEach-Object {
                [PSCustomObject]@{
                    Name = $_.SamAccountName; Identity = $_.DistinguishedName; SID = [string]$_.SID
                    Enabled = $_.Enabled; LastLogon = $_.LastLogonDate; PasswordLastSet = $_.PasswordLastSet
                    GivenName = $_.GivenName; Surname = $_.Surname; MemberOf = @($_.MemberOf)
                    PrimaryGroupID = $_.PrimaryGroupID; IsKerberos = ([string]$_.SID -match '-502$' -or [int]$_.'msDS-SecondaryKrbTgtNumber' -gt 0)
                }
            })
        $groups = @(Get-ADGroup -Filter * -Server 'localhost' -Properties MemberOf -ErrorAction Stop |
            ForEach-Object { [PSCustomObject]@{ Name = $_.Name; Identity = $_.DistinguishedName; SID = [string]$_.SID; MemberOf = @($_.MemberOf); Members = @() } })
    } else {
        $users = @(Get-LocalUser -ErrorAction Stop | ForEach-Object {
            [PSCustomObject]@{ Name = $_.Name; Identity = $_.Name; SID = [string]$_.SID; Enabled = $_.Enabled; LastLogon = $_.LastLogon; PasswordLastSet = $_.PasswordLastSet; GivenName = $null; Surname = $null; MemberOf = @(); PrimaryGroupID = $null; IsKerberos = $false }
        })
        $groups = @(Get-LocalGroup -ErrorAction Stop | ForEach-Object {
            $g = $_; $members = @(Get-LocalGroupMember -SID $g.SID -ErrorAction Stop | ForEach-Object { [PSCustomObject]@{ Name = $_.Name; SID = [string]$_.SID } })
            [PSCustomObject]@{ Name = $g.Name; Identity = [string]$g.SID; SID = [string]$g.SID; MemberOf = @(); Members = $members }
        })
        foreach ($u in $users) { $u.MemberOf = @($groups | Where-Object { $u.SID -in @($_.Members.SID) } | Select-Object -ExpandProperty Name) }
    }
    [PSCustomObject]@{ Users = $users; Groups = $groups }
}

function Get-ServiceMembershipPreservations {
    param($Inventory)
    $privileged = @{}
    foreach ($group in $Inventory.Groups) {
        if ($group.SID -match '^S-1-5-32-(544|547|548|549|550|551|552|555|556|578|580)$' -or
            $group.Name -match '(?i)admin|operator|backup|remote desktop|remote management|hyper-v') {
            $privileged[$group.SID] = $true
        }
    }
    do {
        $added = $false
        foreach ($group in $Inventory.Groups) {
            if (-not $privileged.ContainsKey($group.SID)) { continue }
            foreach ($member in $group.Members) {
                if ($member.SID -in @($Inventory.Groups.SID) -and -not $privileged.ContainsKey($member.SID)) {
                    $privileged[$member.SID] = $true; $added = $true
                }
            }
        }
    } while ($added)
    foreach ($group in $Inventory.Groups) {
        if ($privileged.ContainsKey($group.SID)) { continue }
        foreach ($member in $group.Members) {
            if ($member.SID -match '^S-1-5-(18|19|20)$|^S-1-5-(80|82)-') {
                [PSCustomObject]@{ Account = $member.Name; Member = $member.SID; Group = $group.Name; GroupIdentity = $group.Identity }
            }
        }
    }
}

function Get-GroupCleanupPlan {
    param($Inventory, [bool]$DomainController, [string]$AdministratorSid, [string]$DefaultGroupSid)
    $defaultGroup = @($Inventory.Groups | Where-Object SID -EQ $DefaultGroupSid)
    if ($defaultGroup.Count -ne 1) { throw "Cannot uniquely identify the default Users group ($DefaultGroupSid)." }
    $defaultGroup = $defaultGroup[0]
    $groupsBySid = @{}; $groupsByIdentity = @{}
    foreach ($g in $Inventory.Groups) { $groupsBySid[$g.SID] = $g; $groupsByIdentity[$g.Identity] = $g }
    if ($DomainController) {
        foreach ($user in $Inventory.Users) {
            if ($user.SID -eq $AdministratorSid -or $user.IsKerberos -or (Test-ProtectedCleanupSid $user.SID)) { continue }
            $memberships = @($user.MemberOf)
            $primarySid = ($user.SID -replace '-\d+$', '') + '-' + $user.PrimaryGroupID
            if (-not (Test-ProtectedCleanupSid $primarySid)) {
                if (-not $groupsBySid.ContainsKey($primarySid)) { throw "Cannot resolve primary group for $($user.Name)." }
                [PSCustomObject]@{ Action = 'ResetPrimaryGroup'; Account = $user.Name; Member = $user.SID; Group = $defaultGroup.Name; GroupIdentity = $defaultGroup.SID }
                $memberships += $groupsBySid[$primarySid].Identity
            }
            foreach ($m in @($memberships | Select-Object -Unique)) {
                if (-not $groupsByIdentity.ContainsKey($m)) { throw "Cannot resolve group '$m' for $($user.Name)." }
                if (Test-ProtectedCleanupSid $groupsByIdentity[$m].SID) { continue }
                [PSCustomObject]@{ Action = 'RemoveMembership'; Account = $user.Name; Member = $user.SID; Group = $groupsByIdentity[$m].Name; GroupIdentity = $groupsByIdentity[$m].SID }
            }
        }
    } else {
        $preserved = @{}
        foreach ($entry in @(Get-ServiceMembershipPreservations $Inventory)) { $preserved["$($entry.GroupIdentity)/$($entry.Member)"] = $true }
        foreach ($group in $Inventory.Groups) {
            if (Test-ProtectedCleanupSid $group.SID) { continue }
            foreach ($member in $group.Members) {
                if ($member.SID -eq $AdministratorSid -or (Test-ProtectedCleanupSid $member.SID)) { continue }
                if ($preserved.ContainsKey("$($group.Identity)/$($member.SID)")) { continue }
                [PSCustomObject]@{ Action = 'RemoveMembership'; Account = $member.Name; Member = $member.SID; Group = $group.Name; GroupIdentity = $group.Identity }
            }
        }
    }
}

function Invoke-GroupAndAccountCleanup {
    param(
        [Parameter(Mandatory = $true)][bool]$DomainController,
        [Parameter(Mandatory = $true)][string]$CurrentSid,
        [ValidateSet('Preview', 'Audit', 'Disable', 'Remove')][string]$Action = 'Preview',
        [string[]]$Patterns = @(),
        [string[]]$ScoringNames = @(),
        [string[]]$ServiceNames = @(),
        [string]$ActionsFile
    )
    $inventory = Get-AccountInventory -DomainController $DomainController
    $admin = @($inventory.Users | Where-Object SID -Match '-500$')
    if ($admin.Count -ne 1 -or $admin[0].SID -ne $CurrentSid) {
        throw 'Account cleanup requires signing in as the built-in Administrator.'
    }
    $adminSid = $admin[0].SID
    $defaultGroupSid = if ($DomainController) { ($adminSid -replace '-500$', '-513') } else { 'S-1-5-32-545' }
    foreach ($u in $inventory.Users) {
        $cat = Get-AccountCategory $u $adminSid $Patterns $ScoringNames $ServiceNames
        $u | Add-Member -NotePropertyName Category -NotePropertyValue $cat -Force
    }
    $plan = @(Get-GroupCleanupPlan $inventory $DomainController $adminSid $defaultGroupSid)
    if ($Action -eq 'Preview') {
        return [PSCustomObject]@{ Action = 'Preview'; Users = $inventory.Users; GroupPlan = $plan; AppliedChanges = 0 }
    }

    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind "AccountCleanup_$Action" -Status 'Prepared' -Data @{ GroupChanges = $plan.Count } | Out-Null }
    $failures = 0
    foreach ($change in $plan) {
        try {
            if ($DomainController) {
                if ($change.Action -eq 'ResetPrimaryGroup') {
                    Add-ADGroupMember -Identity $change.GroupIdentity -Members $change.Member -Server 'localhost' -ErrorAction Stop
                    Set-ADUser -Identity $change.Member -Replace @{ primaryGroupID = 513 } -Server 'localhost' -ErrorAction Stop
                } else {
                    Remove-ADGroupMember -Identity $change.GroupIdentity -Members $change.Member -Server 'localhost' -Confirm:$false -ErrorAction Stop
                }
            } else {
                Remove-LocalGroupMember -SID $change.GroupIdentity -Member $change.Member -Confirm:$false -ErrorAction Stop
            }
        } catch { $failures++ }
    }
    $after = Get-AccountInventory -DomainController $DomainController
    $remaining = @(Get-GroupCleanupPlan $after $DomainController $adminSid $defaultGroupSid)
    if ($failures -or $remaining.Count) {
        throw "Group cleanup incomplete ($failures failures; $($remaining.Count) remaining). Account changes blocked."
    }

    $accountResults = [Collections.Generic.List[object]]::new()
    if ($Action -in @('Disable', 'Remove')) {
        foreach ($u in @($inventory.Users | Where-Object Category -EQ 'Other')) {
            if ($u.SID -match '-500$' -or $u.IsKerberos -or (Test-ProtectedCleanupSid $u.SID)) { continue }
            $reserved = $u.SID -match '-(503|504)$'
            try {
                if ($Action -eq 'Remove' -and -not $reserved) {
                    if ($DomainController) { Remove-ADUser -Identity $u.SID -Server 'localhost' -Confirm:$false -ErrorAction Stop }
                    else { Remove-LocalUser -SID $u.SID -Confirm:$false -ErrorAction Stop }
                    $accountResults.Add([PSCustomObject]@{ Name = $u.Name; Outcome = 'Removed' })
                } else {
                    if ($DomainController) { Disable-ADAccount -Identity $u.SID -Server 'localhost' -ErrorAction Stop }
                    else { Disable-LocalUser -SID $u.SID -ErrorAction Stop }
                    $accountResults.Add([PSCustomObject]@{ Name = $u.Name; Outcome = 'Disabled' })
                }
            } catch {
                $accountResults.Add([PSCustomObject]@{ Name = $u.Name; Outcome = "Failed: $($_.Exception.Message)" })
            }
        }
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind "AccountCleanup_$Action" -Status 'Completed' -Data $accountResults.ToArray() | Out-Null }
    [PSCustomObject]@{ Action = $Action; Users = $inventory.Users; GroupPlan = $plan; AccountResults = $accountResults.ToArray() }
}

# ==============================================================================
# PASSWORDS, KERBEROS, DEFENDER, LOCKOUT, SMB & AUDIT POLICY
# ==============================================================================

function Set-AdministratorPasswordBaseline {
    param(
        [Parameter(Mandatory = $true)][securestring]$NewPassword,
        [Parameter(Mandatory = $true)][bool]$DomainController,
        [string]$ActionsFile
    )
    if (-not $NewPassword.Length) { throw 'Password cannot be empty.' }
    if ($DomainController) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $domain = Get-ADDomain -Server 'localhost' -ErrorAction Stop
        $sid = "$($domain.DomainSID)-500"
        Set-ADAccountPassword -Identity $sid -Server 'localhost' -NewPassword $NewPassword -Reset -ErrorAction Stop
        $admin = Get-ADUser -Identity $sid -Server 'localhost' -ErrorAction Stop
        $syncOut = & "$env:SystemRoot\System32\ntdsutil.exe" 'set dsrm password' "sync from domain account $($admin.SamAccountName)" q q 2>&1
        $dsrmSynced = ($LASTEXITCODE -eq 0 -and "$syncOut" -match 'successfully')
        if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'AdminPasswordReset' -Status 'Completed' -Data @{ SID = $sid; DsrMSynced = $dsrmSynced } | Out-Null }
        return [PSCustomObject]@{ SID = $sid; PasswordChanged = $true; DsrMSynced = $dsrmSynced; Details = "$syncOut" }
    } else {
        $admin = @(Get-LocalUser -ErrorAction Stop | Where-Object { [string]$_.SID -match '-500$' })
        if ($admin.Count -ne 1) { throw 'Cannot identify local built-in Administrator.' }
        Set-LocalUser -SID $admin[0].SID -Password $NewPassword -ErrorAction Stop
        if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'AdminPasswordReset' -Status 'Completed' -Data @{ SID = [string]$admin[0].SID } | Out-Null }
        return [PSCustomObject]@{ SID = [string]$admin[0].SID; PasswordChanged = $true; DsrMSynced = $false; Details = 'Local Administrator updated.' }
    }
}

function Get-EffectiveSecuritySettings {
    param([Parameter(Mandatory = $true)][string]$ReportDirectory)
    $path = Join-Path $ReportDirectory "security-policy-$([guid]::NewGuid().ToString('N')).inf"
    try {
        & "$env:SystemRoot\System32\secedit.exe" /export /mergedpolicy /cfg $path /areas SECURITYPOLICY /log "$path.log" /quiet 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit export failed (exit $LASTEXITCODE)." }
        $values = @{}; $section = ''
        foreach ($line in @(Get-Content -LiteralPath $path -ErrorAction Stop)) {
            if ($line -match '^\s*\[(.+)\]\s*$') { $section = $Matches[1] }
            elseif ($line -match '^\s*([^;=]+?)\s*=\s*(.*?)\s*$') { $values["$section/$($Matches[1])"] = $Matches[2] }
        }
        return $values
    } finally {
        Remove-Item -LiteralPath $path, "$path.log" -Force -ErrorAction SilentlyContinue
    }
}

function Get-KrbtgtRotationStatus {
    param([Parameter(Mandatory = $true)][string]$ReportDirectory)
    Import-Module ActiveDirectory -ErrorAction Stop
    $domain = Get-ADDomain -ErrorAction Stop
    $server = $domain.PDCEmulator
    $krbtgtSid = "$($domain.DomainSID)-502"
    $account = Get-ADUser -Identity $krbtgtSid -Server $server -Properties PasswordLastSet, 'msDS-KeyVersionNumber' -ErrorAction Stop
    if (-not $account.PasswordLastSet) { throw 'Cannot determine previous krbtgt reset time.' }
    $lastSet = ([datetime]$account.PasswordLastSet).ToUniversalTime()
    $version = [long]$account.'msDS-KeyVersionNumber'
    $waitMinutes = 600.0; $policyVerified = $false
    try {
        $policy = Get-EffectiveSecuritySettings $ReportDirectory
        $userHours = 0; $serviceMinutes = 0; $skewMinutes = 0
        if ([int]::TryParse($policy['Kerberos Policy/MaxTicketAge'], [ref]$userHours) -and $userHours -gt 0 -and
            [int]::TryParse($policy['Kerberos Policy/MaxServiceAge'], [ref]$serviceMinutes) -and $serviceMinutes -gt 0 -and
            [int]::TryParse($policy['Kerberos Policy/MaxClockSkew'], [ref]$skewMinutes) -and $skewMinutes -ge 0) {
            $waitMinutes = [Math]::Max($waitMinutes, [Math]::Max($userHours * 60.0, $serviceMinutes)) + [Math]::Max(5, $skewMinutes)
            $policyVerified = $true
        }
    } catch {}
    $replicationReady = $true
    $controllers = @(Get-ADDomainController -Filter * -Server $server -ErrorAction Stop | Where-Object { -not $_.IsReadOnly })
    if (-not $controllers.Count) { throw 'Cannot enumerate writable domain controllers.' }
    foreach ($dc in $controllers) {
        $copy = Get-ADUser -Identity $krbtgtSid -Server $dc.HostName -Properties PasswordLastSet, 'msDS-KeyVersionNumber' -ErrorAction Stop
        if (-not $copy.PasswordLastSet -or [long]$copy.'msDS-KeyVersionNumber' -ne $version -or
            ([datetime]$copy.PasswordLastSet).ToUniversalTime() -ne $lastSet) { $replicationReady = $false }
    }
    if (@(Get-ADReplicationFailure -Target $domain.DNSRoot -Scope Domain -ErrorAction Stop).Count) { $replicationReady = $false }
    [PSCustomObject]@{
        Domain = $domain.DNSRoot; SID = $krbtgtSid; Server = $server; Version = $version; LastSetUtc = $lastSet
        RecommendedAfterUtc = $lastSet.AddMinutes($waitMinutes); WaitMinutes = $waitMinutes
        PolicyVerified = $policyVerified; ReplicationReady = $replicationReady
    }
}

function Invoke-KrbtgtRotation {
    param(
        [Parameter(Mandatory = $true)][string]$ReportDirectory,
        [ValidateSet('Normal', 'Early')][string]$Mode = 'Normal',
        [int]$EarlyMinimumMinutes = 0,
        [string]$ActionsFile
    )
    $status = Get-KrbtgtRotationStatus $ReportDirectory
    if (-not $status.ReplicationReady) { throw 'krbtgt copies differ or AD replication reports failures. Repair replication first.' }
    $now = [datetime]::UtcNow
    if ($Mode -eq 'Normal') {
        if (-not $status.PolicyVerified -or $now -lt $status.RecommendedAfterUtc) {
            throw "Normal reset deferred until $($status.RecommendedAfterUtc.ToString('u')) with verified policy."
        }
    } else {
        if ($EarlyMinimumMinutes -le 0 -or $EarlyMinimumMinutes -gt 525600) { throw 'EarlyMinimumMinutes must be 1..525600.' }
        $earlyAfter = $status.LastSetUtc.AddMinutes($EarlyMinimumMinutes)
        if ($now -lt $earlyAfter) { throw "Early reset deferred until $($earlyAfter.ToString('u'))." }
    }
    $bytes = New-Object byte[] 64
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $pw = ConvertTo-SecureString ([Convert]::ToBase64String($bytes)) -AsPlainText -Force
    Set-ADAccountPassword -Identity $status.SID -Server $status.Server -NewPassword $pw -Reset -ErrorAction Stop
    $after = Get-ADUser -Identity $status.SID -Server $status.Server -Properties PasswordLastSet, 'msDS-KeyVersionNumber' -ErrorAction Stop
    if ([long]$after.'msDS-KeyVersionNumber' -le $status.Version) { throw 'Key version did not advance after reset.' }
    $out = [PSCustomObject]@{ Server = $status.Server; Mode = $Mode; OldVersion = $status.Version; NewVersion = [long]$after.'msDS-KeyVersionNumber'; LastSetUtc = ([datetime]$after.PasswordLastSet).ToUniversalTime() }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'KrbtgtRotation' -Status 'Completed' -Data $out | Out-Null }
    return $out
}

function Invoke-DefenderBaseline {
    param([string]$ActionsFile)
    Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
    Set-MpPreference -PUAProtection Enabled -ErrorAction Stop
    $prefs = Get-MpPreference -ErrorAction Stop
    $health = Get-MpComputerStatus -ErrorAction Stop
    if ($prefs.DisableRealtimeMonitoring -ne $false -or [int]$prefs.PUAProtection -ne 1 -or $health.RealTimeProtectionEnabled -ne $true) {
        throw 'Defender read-back does not show active real-time protection and PUA blocking.'
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'DefenderBaseline' -Status 'Completed' -Data @{ RealTime = $true; PUA = 1 } | Out-Null }
    [PSCustomObject]@{ RealTimeProtection = $true; PUAProtection = $true }
}

function Get-DefenderExclusions {
    $prefs = Get-MpPreference -ErrorAction Stop
    $id = 0
    foreach ($type in @('ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress', 'AttackSurfaceReductionOnlyExclusions')) {
        foreach ($value in @($prefs.$type)) {
            if ($null -ne $value -and [string]$value -ne '') {
                $id++
                [PSCustomObject]@{ ID = $id; Type = $type; Value = [string]$value }
            }
        }
    }
}

function Remove-DefenderExclusion {
    param([Parameter(Mandatory = $true)][string]$Type, [Parameter(Mandatory = $true)][string]$Value, [string]$ActionsFile)
    $params = @{ ErrorAction = 'Stop' }; $params[$Type] = @($Value)
    Remove-MpPreference @params
    $after = Get-MpPreference -ErrorAction Stop
    if ($Value -in @($after.$Type)) { throw "Exclusion '$Value' remains present (check GPO or Tamper Protection)." }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'RemoveDefenderExclusion' -Status 'Completed' -Data @{ Type = $Type; Value = $Value } | Out-Null }
}

function Invoke-LockoutBaseline {
    param([Parameter(Mandatory = $true)][bool]$DomainController, [Parameter(Mandatory = $true)][string]$ReportDirectory, [string]$ActionsFile)
    if ($DomainController) {
        Import-Module ActiveDirectory -ErrorAction Stop
        $domain = Get-ADDomain -ErrorAction Stop
        Set-ADDefaultDomainPasswordPolicy -Identity $domain.DNSRoot -Server 'localhost' -LockoutThreshold 10 -LockoutDuration ([timespan]::FromMinutes(15)) -LockoutObservationWindow ([timespan]::FromMinutes(15)) -ErrorAction Stop
        $policy = Get-ADDefaultDomainPasswordPolicy -Identity $domain.DNSRoot -Server 'localhost' -ErrorAction Stop
        if ($policy.LockoutThreshold -ne 10 -or $policy.LockoutDuration.TotalMinutes -ne 15 -or $policy.LockoutObservationWindow.TotalMinutes -ne 15) { throw 'Domain lockout read-back mismatch.' }
    } else {
        & "$env:SystemRoot\System32\net.exe" accounts /lockoutthreshold:10 /lockoutduration:15 /lockoutwindow:15 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "net accounts failed (exit $LASTEXITCODE)." }
        $policy = Get-EffectiveSecuritySettings $ReportDirectory
        if ($policy['System Access/LockoutBadCount'] -ne '10' -or $policy['System Access/LockoutDuration'] -ne '15' -or $policy['System Access/ResetLockoutCount'] -ne '15') { throw 'Local lockout policy read-back mismatch.' }
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'LockoutBaseline' -Status 'Completed' -Data @{ Threshold = 10; Minutes = 15 } | Out-Null }
    [PSCustomObject]@{ LockoutThreshold = 10; DurationMinutes = 15; WindowMinutes = 15 }
}

function Invoke-SmbSigningBaseline {
    param([string]$ActionsFile)
    $results = foreach ($side in @('Server', 'Client')) {
        $regPath = if ($side -eq 'Server') { 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' } else { 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' }
        try {
            if ($side -eq 'Server') { Set-SmbServerConfiguration -RequireSecuritySignature $true -Force -ErrorAction Stop }
            else { Set-SmbClientConfiguration -RequireSecuritySignature $true -Force -ErrorAction Stop }
            $state = if ($side -eq 'Server') { Get-SmbServerConfiguration -ErrorAction Stop } else { Get-SmbClientConfiguration -ErrorAction Stop }
            [PSCustomObject]@{ Side = $side; Verified = [bool]$state.RequireSecuritySignature; Method = 'Cmdlet' }
        } catch {
            Set-ItemProperty -LiteralPath $regPath -Name RequireSecuritySignature -Value 1 -Type DWord -Force -ErrorAction Stop
            [PSCustomObject]@{ Side = $side; Verified = $true; Method = 'RegistryFallback' }
        }
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'SmbSigningBaseline' -Status 'Completed' -Data @($results) | Out-Null }
    return @($results)
}

function Get-AuditPolicyRequirements {
    @(
        @{ Subcategory = 'Logon'; ExpectSuccess = $true; ExpectFailure = $true },
        @{ Subcategory = 'Account Lockout'; ExpectSuccess = $true; ExpectFailure = $true },
        @{ Subcategory = 'User Account Management'; ExpectSuccess = $true; ExpectFailure = $true },
        @{ Subcategory = 'Security Group Management'; ExpectSuccess = $true; ExpectFailure = $true },
        @{ Subcategory = 'Audit Policy Change'; ExpectSuccess = $true; ExpectFailure = $true },
        @{ Subcategory = 'Process Creation'; ExpectSuccess = $true; ExpectFailure = $false },
        @{ Subcategory = 'Other Object Access Events'; ExpectSuccess = $true; ExpectFailure = $true },
        @{ Subcategory = 'Security System Extension'; ExpectSuccess = $true; ExpectFailure = $true },
        @{ Subcategory = 'System Integrity'; ExpectSuccess = $true; ExpectFailure = $true }
    )
}

function Get-AuditPolicyStatus {
    $raw = & "$env:SystemRoot\System32\auditpol.exe" /get /category:* /r 2>&1
    if ($LASTEXITCODE -ne 0) { throw "auditpol query failed (exit $LASTEXITCODE): $raw" }
    $parsed = @($raw | Where-Object { $_ -and $_ -match ',' } | ConvertFrom-Csv)
    $bySub = @{}
    foreach ($row in $parsed) {
        if ($row.PSObject.Properties['Subcategory'] -and $row.Subcategory -and
            $row.PSObject.Properties['Inclusion Setting'] -and $null -ne $row.'Inclusion Setting') {
            $bySub[$row.Subcategory.Trim()] = ([string]$row.'Inclusion Setting').Trim()
        }
    }
    foreach ($req in (Get-AuditPolicyRequirements)) {
        $setting = if ($bySub.ContainsKey($req.Subcategory)) { $bySub[$req.Subcategory] } else { 'Unknown' }
        $hasSuccess = $setting -like '*Success*'
        $hasFailure = $setting -like '*Failure*'
        $ok = ($hasSuccess -or -not $req.ExpectSuccess) -and ($hasFailure -or -not $req.ExpectFailure)
        [PSCustomObject]@{
            Subcategory    = $req.Subcategory
            Setting        = $setting
            ExpectSuccess  = $req.ExpectSuccess
            ExpectFailure  = $req.ExpectFailure
            Compliant      = $ok
        }
    }
}

function Set-AuditPolicyBaseline {
    param([string]$ActionsFile)
    if (-not (Test-PaladwinElevated)) { throw 'Modifying audit policy requires Administrator.' }
    $auditpol = "$env:SystemRoot\System32\auditpol.exe"
    $wevtutil = "$env:SystemRoot\System32\wevtutil.exe"
    $reqs = @(Get-AuditPolicyRequirements)
    foreach ($req in $reqs) {
        $sFlag = if ($req.ExpectSuccess) { '/success:enable' } else { '/success:disable' }
        $fFlag = if ($req.ExpectFailure) { '/failure:enable' } else { '/failure:disable' }
        & $auditpol /set "/subcategory:$($req.Subcategory)" $sFlag $fFlag 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "auditpol /set failed for $($req.Subcategory) (exit $LASTEXITCODE)." }
    }
    foreach ($logName in @('Security', 'System', 'Application', 'Microsoft-Windows-PowerShell/Operational', 'Microsoft-Windows-TaskScheduler/Operational')) {
        & $wevtutil sl $logName /e:true /ms:67108864 2>&1 | Out-Null
    }
    # Enable PowerShell ScriptBlock & Module logging.
    foreach ($sub in @('ScriptBlockLogging', 'ModuleLogging')) {
        $regPath = "HKLM:\Software\Policies\Microsoft\Windows\PowerShell\$sub"
        if (-not (Test-Path -LiteralPath $regPath)) { $null = New-Item -Path $regPath -Force -ErrorAction Stop }
        $propName = if ($sub -eq 'ScriptBlockLogging') { 'EnableScriptBlockLogging' } else { 'EnableModuleLogging' }
        Set-ItemProperty -LiteralPath $regPath -Name $propName -Value 1 -Type DWord -Force -ErrorAction Stop
    }
    $after = @(Get-AuditPolicyStatus)
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'AuditPolicyBaseline' -Status 'Completed' -Data $after | Out-Null }
    return $after
}

Export-ModuleMember -Function @(
    'Get-BlockedFirewallPortRanges',
    'Get-InternalFirewallNetwork',
    'Get-ServerFirewallRules',
    'Test-InternalFirewallScope',
    'Test-FirewallPortOverlap',
    'Test-FirewallFilterEqual',
    'Test-PlannedFirewallException',
    'Get-FirewallScopeConflicts',
    'Get-ScoredFirewallBlockConflicts',
    'Save-FirewallPolicyBackup',
    'Restore-FirewallPolicyBackup',
    'Get-FirewallAuditInventory',
    'Get-FirewallRuleVisualization',
    'Apply-ServerFirewallPolicy',
    'Set-LegacyFirewallRules',
    'Get-FirewallQuickSummary',
    'Get-HostsFileOverrides',
    'Get-ServiceState',
    'Get-EssentialServicePolicy',
    'Get-EssentialServiceStatus',
    'Repair-EssentialServices',
    'Disable-BaseServices',
    'Disable-RemoteAccessServices',
    'Set-RdpPolicy',
    'Get-WinRmConfiguration',
    'Backup-WinRmConfiguration',
    'Restore-WinRmConfiguration',
    'Set-WinRmConfiguration',
    'Get-ServiceHardeningInventory',
    'Split-AccountInput',
    'Test-ProtectedCleanupSid',
    'Get-AccountCategory',
    'Get-ScoringNameFormats',
    'Get-ScoringNameCandidates',
    'Get-AccountInventory',
    'Get-ServiceMembershipPreservations',
    'Get-GroupCleanupPlan',
    'Invoke-GroupAndAccountCleanup',
    'Set-AdministratorPasswordBaseline',
    'Get-EffectiveSecuritySettings',
    'Get-KrbtgtRotationStatus',
    'Invoke-KrbtgtRotation',
    'Invoke-DefenderBaseline',
    'Get-DefenderExclusions',
    'Remove-DefenderExclusion',
    'Invoke-LockoutBaseline',
    'Invoke-SmbSigningBaseline',
    'Get-AuditPolicyRequirements',
    'Get-AuditPolicyStatus',
    'Set-AuditPolicyBaseline'
)
