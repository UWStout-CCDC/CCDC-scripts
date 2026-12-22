#Requires -Version 5.1

Set-StrictMode -Version Latest

# ==============================================================================
# DNS AUDIT, RECOVERY, RESTORE & LOGGING WORKFLOWS
# ==============================================================================

function Test-DnsHostLabel {
    param([string]$Label)
    $Label -match '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
}

function Get-DnsDomainInput {
    param([string]$DomainName, $Context)
    $name = $DomainName.Trim().TrimEnd('.').ToLowerInvariant()
    if ($name -notmatch '^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$') {
        throw 'Enter a fully qualified DNS domain name.'
    }
    if ($Context -and $Context.Verified -and $name -ne $Context.DomainName) {
        throw "Entered domain '$name' does not match the local AD domain '$($Context.DomainName)'."
    }
    $name
}

function Get-DnsRecoveryNetwork {
    param([Parameter(Mandatory = $true)][string]$NetworkId)
    return (Resolve-PaladwinNetworkCidr $NetworkId)
}

function Test-DnsCompetitionAddress {
    param([string]$Address, $Network)
    $ip = $null
    [ipaddress]::TryParse($Address, [ref]$ip) -and $ip.AddressFamily -eq 'InterNetwork' -and
        $ip.ToString() -ceq $Address -and $Address.StartsWith($Network.AddressPrefix) -and
        $Address -notin @($Network.BaseAddress, $Network.BroadcastAddress)
}

function Get-DnsDomainContext {
    Import-Module ActiveDirectory -ErrorAction Stop
    $domain = Get-ADDomain -Server localhost -ErrorAction Stop
    $forest = Get-ADForest -Server localhost -ErrorAction Stop
    $dc = Get-ADDomainController -Identity $env:COMPUTERNAME -Server localhost -ErrorAction Stop
    if ($dc.IsReadOnly) { throw 'A writable DC is required.' }
    $root = Get-ADRootDSE -Server localhost -ErrorAction Stop
    $servers = @(Get-ADObject -Server localhost -SearchBase "CN=Sites,$($root.configurationNamingContext)" -LDAPFilter '(objectClass=server)' -Properties dNSHostName -ErrorAction Stop)
    $controllers = @(@($servers | ForEach-Object { $_.dNSHostName } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() }) + $dc.HostName.ToLowerInvariant() | Sort-Object -Unique)
    [PSCustomObject]@{ DomainName = $domain.DNSRoot.ToLowerInvariant(); ForestName = $forest.Name.ToLowerInvariant(); HostName = $dc.HostName.ToLowerInvariant(); ControllerNames = $controllers; Verified = $true }
}

function New-DnsRecoveryConfiguration {
    param([string]$DomainName, [object[]]$Records, $Context, $Network)
    $domain = Get-DnsDomainInput $DomainName $Context
    $names = @{}
    foreach ($record in $Records) {
        $name = $record.Name.Trim().ToLowerInvariant()
        if (-not (Test-DnsHostLabel $name) -or -not (Test-DnsCompetitionAddress $record.IPAddress $Network)) { throw "Invalid hostname or address for $($Network.NetworkId): $name $($record.IPAddress)" }
        if ($names.ContainsKey($name)) { throw "Duplicate hostname: $name" }
        $names[$name] = [PSCustomObject]@{ Name = $name; IPAddress = $record.IPAddress; Canonical = $false }
    }
    if (-not $names.ContainsKey('ad-dns')) { throw 'Keep the reserved ad-dns entry identifying this server.' }
    $address = $names['ad-dns'].IPAddress
    $hostName = ($Context.HostName -split '\.')[0].ToLowerInvariant()
    if (-not (Test-DnsHostLabel $hostName)) { throw 'Cannot identify the local DC hostname.' }
    if ($names.ContainsKey($hostName) -and $names[$hostName].IPAddress -ne $address) { throw "DC hostname '$hostName' conflicts with another planned host." }
    $names[$hostName] = [PSCustomObject]@{ Name = $hostName; IPAddress = $address; Canonical = $true }
    $forward = @($names.Values | Sort-Object Name)
    $reverse = @(foreach ($group in @($forward | Group-Object IPAddress)) {
        $target = @($group.Group | Sort-Object @{ Expression = 'Canonical'; Descending = $true }, Name)[0]
        $ptrName = ($group.Name.Split('.')[3..$Network.NetworkOctets]) -join '.'
        [PSCustomObject]@{ Name = $ptrName; IPAddress = $group.Name; Target = "$($target.Name).$domain." }
    })
    [PSCustomObject]@{
        DomainName = $domain; ForestName = $Context.ForestName; HostName = "$hostName.$domain"
        ControllerNames = @($Context.ControllerNames); ContextVerified = $Context.Verified
        ExtraRetainedNames = @(); ServerAddress = $address; NetworkId = $Network.NetworkId
        ReverseZone = $Network.ReverseZone; Records = $forward; PtrRecords = $reverse
    }
}

function Get-DnsRecordValue {
    param($Record)
    switch ([string]$Record.RecordType) {
        'A' { [string]$Record.RecordData.IPv4Address }
        'PTR' { ([string]$Record.RecordData.PtrDomainName).TrimEnd('.').ToLowerInvariant() + '.' }
        'CNAME' { ([string]$Record.RecordData.HostNameAlias).TrimEnd('.').ToLowerInvariant() + '.' }
        'AAAA' { [string]$Record.RecordData.IPv6Address }
        'NS' { [string]$Record.RecordData.NameServer }
        'MX' { "$($Record.RecordData.Preference) $($Record.RecordData.MailExchange)" }
        'SRV' { "$($Record.RecordData.DomainName):$($Record.RecordData.Port)" }
        'TXT' { @($Record.RecordData.DescriptiveText) -join ' | ' }
        'SOA' { [string]$Record.RecordData.PrimaryServer }
        default { [string]$Record.RecordType }
    }
}

function Get-DnsNodeFingerprint {
    param([object[]]$Records)
    @($Records | ForEach-Object { "$($_.RecordType)|$(Get-DnsRecordValue $_)|$($_.TimeToLive.TotalSeconds)" } | Sort-Object) -join ';'
}

function Get-DnsFullRecordFingerprint {
    param($Record)
    $fields = [ordered]@{}
    $properties = if ($Record.RecordData.CimInstanceProperties) { $Record.RecordData.CimInstanceProperties } else { $Record.RecordData.PSObject.Properties }
    foreach ($property in @($properties | Sort-Object Name)) {
        if ($property.Name -like 'Cim*' -or $property.Name -like 'PS*') { continue }
        $fields[$property.Name] = @($property.Value | ForEach-Object { [string]$_ })
    }
    [ordered]@{ Name = $Record.HostName; Type = [string]$Record.RecordType; TTL = $Record.TimeToLive.TotalSeconds; Data = $fields } | ConvertTo-Json -Depth 8 -Compress
}

function Get-DnsRecoverySnapshot {
    $errors = [Collections.Generic.List[string]]::new()
    $services = @(foreach ($name in @('DNS', 'NTDS', 'Netlogon', 'Kdc', 'Dnscache', 'ADWS')) {
        try { $svc = Get-Service -Name $name -ErrorAction Stop; [PSCustomObject]@{ Name = $name; Status = [string]$svc.Status; StartType = [string]$svc.StartType } }
        catch { $errors.Add("Service ${name}: $_"); [PSCustomObject]@{ Name = $name; Status = 'Unavailable'; StartType = 'Unknown' } }
    })
    $zones = @(); $items = [Collections.Generic.List[object]]::new(); $settings = $null; $forwarders = $null
    try {
        Import-Module DnsServer -ErrorAction Stop
        $zones = @(Get-DnsServerZone -ComputerName localhost -ErrorAction Stop)
        foreach ($z in $zones) {
            if ($z.ZoneType -eq 'Cache' -or $z.ZoneName -eq 'TrustAnchors') { continue }
            try { $items.Add([PSCustomObject]@{ ZoneName = $z.ZoneName; Records = @(Get-DnsServerResourceRecord -ComputerName localhost -ZoneName $z.ZoneName -ErrorAction Stop) }) }
            catch { $errors.Add("Record inventory failed for $($z.ZoneName): $_") }
        }
        $listenIps = @()
        try {
            $dnsParams = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' -Name 'ListenAddresses' -ErrorAction SilentlyContinue
            if ($dnsParams -and $dnsParams.ListenAddresses) { $listenIps = @($dnsParams.ListenAddresses | ForEach-Object { [string]$_ }) }
        } catch {}
        $isRodc = $false
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
            $isRodc = [bool](Get-ADDomainController -Identity $env:COMPUTERNAME -Server localhost -ErrorAction Stop).IsReadOnly
        } catch {}
        $settings = [PSCustomObject]@{
            ListeningIPAddress = $listenIps
            IsReadOnlyDC       = $isRodc
        }
        $forwarders = Get-DnsServerForwarder -ComputerName localhost -ErrorAction Stop
    } catch { $errors.Add("DNS server inventory failed: $_") }
    $addresses = @(); $resolvers = @()
    try {
        $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop)
        $resolvers = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop)
    } catch { $errors.Add("Network inventory failed: $_") }
    [PSCustomObject]@{
        CapturedAtUtc = [datetime]::UtcNow; Complete = ($errors.Count -eq 0); Errors = $errors.ToArray()
        Services = $services; Zones = $zones; ZoneRecords = $items.ToArray(); Settings = $settings; Forwarders = $forwarders; Addresses = $addresses; Resolvers = $resolvers
    }
}

function Get-DnsManagedZonePlan {
    param($Snapshot, $Configuration)
    $targets = @(
        [PSCustomObject]@{ Zone = $Configuration.DomainName; NetworkId = ''; Scope = 'Domain' },
        [PSCustomObject]@{ Zone = $Configuration.ReverseZone; NetworkId = $Configuration.NetworkId; Scope = 'Domain' }
    )
    $msdcs = "_msdcs.$($Configuration.ForestName)"
    $embedded = @($Snapshot.ZoneRecords | Where-Object ZoneName -EQ $Configuration.DomainName | ForEach-Object { $_.Records } | Where-Object { $_.HostName -like '*._msdcs' })
    if ($Configuration.ForestName -eq $Configuration.DomainName -and ($msdcs -in @($Snapshot.Zones.ZoneName) -or -not $embedded.Count)) {
        $targets += [PSCustomObject]@{ Zone = $msdcs; NetworkId = ''; Scope = 'Forest' }
    }
    foreach ($t in $targets) {
        $existing = @($Snapshot.Zones | Where-Object ZoneName -EQ $t.Zone)
        if ($existing.Count -gt 1) { throw "Ambiguous zone: $($t.Zone)" }
        if ($existing.Count -and ($existing[0].ZoneType -ne 'Primary' -or -not $existing[0].IsDsIntegrated -or $existing[0].IsReadOnly -or $existing[0].IsShutdown)) {
            throw "Zone $($t.Zone) is not a writable AD-integrated primary."
        }
        [PSCustomObject]@{ Zone = $t.Zone; NetworkId = $t.NetworkId; Scope = $t.Scope; Action = $(if ($existing.Count) { 'Ensure secure updates/unpaused' } else { 'Create secure AD-integrated zone' }) }
    }
}

function Get-DnsManagedRecordPlan {
    param($Snapshot, $Configuration, [bool]$Rebuild = $false)
    $targets = @(
        foreach ($r in $Configuration.Records) { [PSCustomObject]@{ Zone = $Configuration.DomainName; Name = $r.Name; Type = 'A'; Expected = $r.IPAddress } }
        foreach ($r in $Configuration.PtrRecords) { [PSCustomObject]@{ Zone = $Configuration.ReverseZone; Name = $r.Name; Type = 'PTR'; Expected = $r.Target } }
    )
    foreach ($t in $targets) {
        $types = if ($t.Type -eq 'A') { @('A', 'CNAME') } else { @('PTR') }
        $orig = @($Snapshot.ZoneRecords | Where-Object ZoneName -EQ $t.Zone | ForEach-Object { $_.Records } | Where-Object { $_.HostName -eq $t.Name -and $_.RecordType -in $types })
        $match = @($orig | Where-Object { $_.RecordType -eq $t.Type -and (Get-DnsRecordValue $_) -eq $t.Expected })
        $action = if (-not $orig.Count) { 'Add' } elseif ($Rebuild) { 'Rebuild' } elseif ($match.Count -eq $orig.Count) { 'Keep' } else { 'Repair' }
        [PSCustomObject]@{ Action = $action; Zone = $t.Zone; Name = $t.Name; Type = $t.Type; Expected = $t.Expected; Existing = (@($orig | ForEach-Object { "$($_.RecordType):$(Get-DnsRecordValue $_)" }) -join ', '); Fingerprint = (Get-DnsNodeFingerprint $orig); Original = $orig }
    }
}

function Get-DnsRecordDisposition {
    param($Record, [string]$Zone, $Configuration)
    $scope = @($Configuration.DomainName, $Configuration.ReverseZone)
    if ($Configuration.ForestName -eq $Configuration.DomainName) { $scope += "_msdcs.$($Configuration.ForestName)" }
    $name = ([string]$Record.HostName).ToLowerInvariant(); $type = [string]$Record.RecordType
    $action = 'Remove'; $reason = 'Outside configured hosts and required DNS/AD records'
    $controllers = @(@($Configuration.ControllerNames) + @($Configuration.HostName, "ad-dns.$($Configuration.DomainName)"))
    $fqdn = if ($name -in @('@', '.')) { $Zone } else { "$name.$Zone" }
    if ($Zone -notin $scope) { $action = 'Audit only'; $reason = 'Outside selected recovery zones' }
    elseif (-not $Configuration.ContextVerified) { $action = 'Audit only'; $reason = 'AD metadata must be verified before removal' }
    elseif ($name -in $Configuration.ExtraRetainedNames -or $fqdn -in $Configuration.ExtraRetainedNames) { $action = 'Keep'; $reason = 'Explicit operator exception' }
    elseif ($type -in @('SOA', 'DNSKEY', 'RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'DS', 'SIG', 'KEY')) { $action = 'Keep'; $reason = 'DNS authority/DNSSEC' }
    elseif ($type -eq 'NS' -and ([string]$Record.RecordData.NameServer).TrimEnd('.') -in $controllers) { $action = 'Keep'; $reason = 'AD/DNS nameserver' }
    elseif ($Zone -eq $Configuration.DomainName -and $name -in @($Configuration.Records.Name) -and $type -in @('A', 'CNAME')) { $action = 'Keep'; $reason = 'Managed host' }
    elseif ($Zone -eq $Configuration.ReverseZone -and $name -in @($Configuration.PtrRecords.Name) -and $type -eq 'PTR') { $action = 'Keep'; $reason = 'Managed PTR' }
    elseif ($type -in @('A', 'AAAA') -and ($fqdn -in $controllers -or ($Zone -eq $Configuration.DomainName -and $name -in @('@', '.', 'domaindnszones', 'forestdnszones', 'gc._msdcs')) -or ($Zone -like '_msdcs.*' -and $name -eq 'gc'))) { $action = 'Keep'; $reason = 'AD locator address' }
    elseif ($type -eq 'PTR' -and ([string]$Record.RecordData.PtrDomainName).TrimEnd('.') -in $controllers) { $action = 'Keep'; $reason = 'AD controller reverse lookup' }
    elseif ($type -eq 'CNAME' -and $name -match '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(\._msdcs)?$' -and ([string]$Record.RecordData.HostNameAlias).TrimEnd('.') -in $controllers) { $action = 'Keep'; $reason = 'AD GUID alias' }
    elseif ($type -eq 'SRV' -and $name -match '^_(ldap|kerberos|kpasswd|gc)\._(tcp|udp)(\.|$)' -and ([string]$Record.RecordData.DomainName).TrimEnd('.') -in $controllers) {
        $service = $Matches[1]; $protocol = $Matches[2]
        $port = switch ($service) { 'ldap' { if ($name -match '(^|\.)gc(\.|$)') { 3268 } else { 389 } } 'kerberos' { 88 } 'kpasswd' { 464 } 'gc' { 3268 } }
        if ([int]$Record.RecordData.Port -eq $port -and ($protocol -eq 'tcp' -or $service -in @('kerberos', 'kpasswd'))) { $action = 'Keep'; $reason = 'AD locator SRV' }
    }
    elseif ($Zone -eq $Configuration.DomainName -and $type -eq 'MX' -and ([string]$Record.RecordData.MailExchange).TrimEnd('.') -in @($Configuration.Records | ForEach-Object { "$($_.Name).$($Configuration.DomainName)" })) { $action = 'Keep'; $reason = 'Related mail routing' }
    [PSCustomObject]@{ Action = $action; Reason = $reason }
}

function Get-DnsUnrelatedRecordPlan {
    param($Snapshot, $Configuration)
    foreach ($zone in $Snapshot.ZoneRecords) {
        foreach ($record in $zone.Records) {
            $d = Get-DnsRecordDisposition $record $zone.ZoneName $Configuration
            [PSCustomObject]@{ Action = $d.Action; Zone = $zone.ZoneName; Name = $record.HostName; Type = [string]$record.RecordType; Value = (Get-DnsRecordValue $record); Reason = $d.Reason; Data = (Get-DnsFullRecordFingerprint $record); Original = $record }
        }
    }
}

function Enable-DnsRecoveryServices {
    param([switch]$InstallMissingRole, [string]$ActionsFile)
    Import-Module ServerManager -ErrorAction Stop
    $role = Get-WindowsFeature -Name DNS -ErrorAction Stop
    if (-not $role.Installed) {
        if (-not $InstallMissingRole) { throw 'DNS role is missing. Supply -InstallMissingRole to install it.' }
        $res = Install-WindowsFeature -Name DNS -IncludeManagementTools -ErrorAction Stop
        if (-not $res.Success) { throw 'DNS role installation failed.' }
    }
    Import-Module DnsServer -ErrorAction Stop
    foreach ($name in @('DNS', 'Netlogon', 'Kdc', 'Dnscache', 'ADWS')) {
        $svc = Get-Service -Name $name -ErrorAction Stop
        if ($svc.StartType -ne 'Automatic') { Set-Service -Name $name -StartupType Automatic -ErrorAction Stop }
        if ($svc.Status -ne 'Running') { Start-Service -Name $name -ErrorAction Stop }
    }
    if ((Get-Service -Name NTDS -ErrorAction Stop).Status -ne 'Running') { throw 'AD DS (NTDS) is stopped; repair AD DS before DNS recovery.' }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'EnableDnsServices' -Status 'Completed' -Data @('DNS', 'Netlogon', 'Kdc', 'Dnscache', 'ADWS') | Out-Null }
}

function Invoke-DnsRecoveryPlan {
    param(
        [Parameter(Mandatory = $true)]$Configuration,
        [Parameter(Mandatory = $true)][string]$BackupRoot,
        [bool]$Rebuild = $false,
        [bool]$RemoveUnrelated = $false,
        [bool]$FixClientAdapter = $true,
        [bool]$FixListener = $true,
        [string[]]$Forwarders = @(),
        [string]$ActionsFile
    )
    if (-not (Test-PaladwinElevated)) { throw 'DNS recovery requires Administrator.' }
    $backup = Backup-DnsConfiguration -BackupRoot $BackupRoot
    $before = Get-DnsRecoverySnapshot
    if (-not $before.Complete) { throw "DNS inventory incomplete: $($before.Errors -join '; ')" }
    if ($before.Settings.IsReadOnlyDC) { throw 'Cannot modify DNS on a read-only DC.' }

    $zonePlan = @(Get-DnsManagedZonePlan $before $Configuration)
    $recordPlan = @(Get-DnsManagedRecordPlan $before $Configuration $Rebuild)
    $cleanupPlan = @(Get-DnsUnrelatedRecordPlan $before $Configuration)
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'DnsRecovery' -Status 'Prepared' -Data @{ Backup = $backup.Directory; Zones = $zonePlan.Count; Records = $recordPlan.Count; RemoveUnrelated = $RemoveUnrelated } | Out-Null }

    $adapters = @($before.Addresses | Where-Object { $_.IPAddress -eq $Configuration.ServerAddress -and $_.AddressState -eq 'Preferred' })
    if ($adapters.Count -ne 1) { throw "Configured server IP $($Configuration.ServerAddress) not uniquely preferred locally." }
    if ($FixClientAdapter) { Set-DnsClientServerAddress -InterfaceIndex $adapters[0].InterfaceIndex -ServerAddresses @($Configuration.ServerAddress) -ErrorAction Stop }
    if ($FixListener) {
        $settings = Get-DnsServerSetting -ComputerName localhost -All -ErrorAction Stop
        $list = @($settings.ListeningIPAddress | ForEach-Object { [string]$_ })
        if ($list.Count -and $Configuration.ServerAddress -notin $list) {
            $settings.ListeningIPAddress = @($list + $Configuration.ServerAddress | Select-Object -Unique)
            Set-DnsServerSetting -ComputerName localhost -InputObject $settings -ErrorAction Stop
            Restart-Service -Name DNS -Force -ErrorAction Stop
        }
    }
    if ($Forwarders.Count) { Set-DnsServerForwarder -ComputerName localhost -IPAddress $Forwarders -ErrorAction Stop }

    foreach ($row in $zonePlan) {
        $curr = @(Get-DnsServerZone -ComputerName localhost -ErrorAction Stop | Where-Object ZoneName -EQ $row.Zone)
        if (-not $curr.Count) {
            $opts = @{ ComputerName = 'localhost'; ReplicationScope = $row.Scope; DynamicUpdate = 'Secure'; ErrorAction = 'Stop' }
            if ($row.NetworkId) { Add-DnsServerPrimaryZone @opts -NetworkId $row.NetworkId } else { Add-DnsServerPrimaryZone @opts -Name $row.Zone }
        } else {
            if ($curr[0].IsPaused) { Resume-DnsServerZone -ComputerName localhost -Name $row.Zone -ErrorAction Stop }
            if ($curr[0].DynamicUpdate -ne 'Secure') { Set-DnsServerPrimaryZone -ComputerName localhost -Name $row.Zone -DynamicUpdate Secure -ErrorAction Stop }
        }
    }

    foreach ($change in $recordPlan) {
        if ($change.Action -eq 'Keep') { continue }
        $types = if ($change.Type -eq 'A') { @('A', 'CNAME') } else { @('PTR') }
        $live = @(Get-DnsServerResourceRecord -ComputerName localhost -ZoneName $change.Zone -ErrorAction Stop | Where-Object { $_.HostName -eq $change.Name -and $_.RecordType -in $types })
        if ((Get-DnsNodeFingerprint $live) -cne $change.Fingerprint) { throw "Node changed since preview: $($change.Name).$($change.Zone)" }
        foreach ($r in $live) {
            if ($change.Action -eq 'Rebuild' -or $r.RecordType -eq 'CNAME' -or (Get-DnsRecordValue $r) -ne $change.Expected) {
                Remove-DnsServerResourceRecord -ComputerName localhost -ZoneName $change.Zone -InputObject $r -Force -ErrorAction Stop
            }
        }
        $existingMatch = @(Get-DnsServerResourceRecord -ComputerName localhost -ZoneName $change.Zone -ErrorAction Stop | Where-Object { $_.HostName -eq $change.Name -and $_.RecordType -eq $change.Type -and (Get-DnsRecordValue $_) -eq $change.Expected })
        if (-not $existingMatch.Count) {
            if ($change.Type -eq 'A') { Add-DnsServerResourceRecordA -ComputerName localhost -ZoneName $change.Zone -Name $change.Name -IPv4Address $change.Expected -TimeToLive ([timespan]::FromHours(1)) -ErrorAction Stop }
            else { Add-DnsServerResourceRecordPtr -ComputerName localhost -ZoneName $change.Zone -Name $change.Name -PtrDomainName $change.Expected -TimeToLive ([timespan]::FromHours(1)) -ErrorAction Stop }
        }
    }

    if ($RemoveUnrelated) {
        foreach ($row in @($cleanupPlan | Where-Object Action -EQ 'Remove')) {
            $live = @(Get-DnsServerResourceRecord -ComputerName localhost -ZoneName $row.Zone -ErrorAction Stop | Where-Object { $_.HostName -eq $row.Name -and $_.RecordType -eq $row.Type -and (Get-DnsFullRecordFingerprint $_) -ceq $row.Data })
            if ($live.Count -eq 1) { Remove-DnsServerResourceRecord -ComputerName localhost -ZoneName $row.Zone -InputObject $live[0] -Force -ErrorAction Stop }
        }
    }

    Register-DnsClient -ErrorAction Stop
    & "$env:SystemRoot\System32\nltest.exe" /dsregdns 2>&1 | Out-Null
    $afterBackup = Backup-DnsConfiguration -BackupRoot $BackupRoot
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'DnsRecovery' -Status 'Completed' -Data @{ AfterBackup = $afterBackup.Directory } | Out-Null }
    [PSCustomObject]@{ PreBackup = $backup.Directory; PostBackup = $afterBackup.Directory; ZonesUpdated = $zonePlan.Count; RecordsEvaluated = $recordPlan.Count }
}

function Invoke-DnsDiagBasic {
    param([Parameter(Mandatory = $true)][string]$LogDirectory)
    $dir = Initialize-PaladwinDirectory $LogDirectory -Private
    $outFile = Join-Path $dir ("dcdiag-" + [guid]::NewGuid().ToString('N').Substring(0,8) + '.log')
    & "$env:SystemRoot\System32\dcdiag.exe" /test:DNS /DnsBasic /v 2>&1 | Out-File -LiteralPath $outFile -Encoding UTF8 -ErrorAction Stop
    [PSCustomObject]@{ ExitCode = $LASTEXITCODE; LogPath = $outFile }
}

function Get-DnsStatusSummary {
    $snap = Get-DnsRecoverySnapshot
    $zones = @($snap.Zones | Where-Object { $_.ZoneType -ne 'Cache' -and $_.ZoneName -ne 'TrustAnchors' } | Select-Object ZoneName, ZoneType, IsDsIntegrated, DynamicUpdate, IsPaused)
    $fwds = if ($snap.Forwarders -and $snap.Forwarders.PSObject.Properties['IPAddress'] -and $snap.Forwarders.IPAddress) { @($snap.Forwarders.IPAddress | ForEach-Object { [string]$_ }) } else { @() }
    $logging = $null
    try {
        $diag = Get-DnsServerDiagnostics -ComputerName localhost -ErrorAction Stop
        $ana = Get-WinEvent -ListLog 'Microsoft-Windows-DNSServer/Analytical' -ErrorAction SilentlyContinue
        $logging = [PSCustomObject]@{ EventLogLevel = $diag.EventLogLevel; Queries = [bool]$diag.Queries; LogFilePath = [string]$diag.LogFilePath; AnalyticalLogEnabled = $(if ($ana) { [bool]$ana.IsEnabled } else { $false }) }
    } catch {}
    [PSCustomObject]@{ Services = $snap.Services; Zones = $zones; Forwarders = $fwds; Logging = $logging; Error = ($snap.Errors -join '; ') }
}

function Backup-DnsConfiguration {
    param([Parameter(Mandatory = $true)][string]$BackupRoot)
    $root = Initialize-PaladwinDirectory $BackupRoot -Private
    $id = "dns-$(Get-Date -Format 'yyyyMMdd-HHmmss')-$([guid]::NewGuid().ToString('N').Substring(0,8))"
    $dir = Initialize-PaladwinDirectory (Join-Path $root $id) -Private

    Import-Module DnsServer -ErrorAction Stop
    $zones = @(Get-DnsServerZone -ComputerName localhost -ErrorAction Stop | Sort-Object ZoneName)
    $zones | Export-Clixml -LiteralPath (Join-Path $dir 'zones.xml') -Depth 12 -ErrorAction Stop
    Get-DnsServerSetting -ComputerName localhost -All -ErrorAction Stop | Export-Clixml -LiteralPath (Join-Path $dir 'server-settings.xml') -Depth 12 -ErrorAction Stop
    Get-DnsServerForwarder -ComputerName localhost -ErrorAction Stop | Export-Clixml -LiteralPath (Join-Path $dir 'forwarders.xml') -Depth 12 -ErrorAction Stop
    Get-DnsServerRootHint -ComputerName localhost -ErrorAction Stop | Export-Clixml -LiteralPath (Join-Path $dir 'root-hints.xml') -Depth 12 -ErrorAction Stop
    $zoneIndex = [Collections.Generic.List[object]]::new()
    foreach ($zone in $zones) {
        if ($zone.ZoneType -eq 'Cache' -or $zone.ZoneName -eq 'TrustAnchors') { continue }
        $seq = ($zoneIndex.Count + 1).ToString('D4')
        $zoneDir = Initialize-PaladwinDirectory (Join-Path $dir "zone-$seq") -Private
        $records = @(Get-DnsServerResourceRecord -ComputerName localhost -ZoneName $zone.ZoneName -ErrorAction Stop)
        $records | Export-Clixml -LiteralPath (Join-Path $zoneDir 'records.xml') -Depth 12 -ErrorAction Stop
        $records | Select-Object HostName, RecordType, TimeToLive | Export-Csv -LiteralPath (Join-Path $zoneDir 'records.csv') -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
        $zoneIndex.Add([PSCustomObject]@{ ID = $seq; ZoneName = $zone.ZoneName; RecordCount = $records.Count })
    }
    $zoneIndex.ToArray() | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $dir 'zone-index.json') -Encoding UTF8 -ErrorAction Stop
    $files = @(Get-ChildItem -LiteralPath $dir -Recurse -File -ErrorAction Stop | Sort-Object FullName | ForEach-Object {
        [PSCustomObject]@{ Path = $_.FullName.Substring($dir.Length + 1).Replace('\', '/'); Length = $_.Length; SHA256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
    })
    $manifestPath = Join-Path $dir 'manifest.json'
    [ordered]@{ Kind = 'PaladwinDnsBackup'; CapturedUtc = [DateTimeOffset]::UtcNow.ToString('o'); HostName = $env:COMPUTERNAME; Zones = $zoneIndex.ToArray(); Files = $files } |
        ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding UTF8 -ErrorAction Stop
    $hash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256 -ErrorAction Stop).Hash
    [IO.File]::WriteAllText((Join-Path $dir 'manifest.sha256'), "$hash`r`n", [Text.UTF8Encoding]::new($false))
    [PSCustomObject]@{ Directory = $dir; ManifestSha256 = $hash; ZoneCount = $zoneIndex.Count }
}

function Test-DnsBackupBundle {
    param([Parameter(Mandatory = $true)][string]$BackupDirectory, [string]$TrustedManifestSha256)
    if (-not (Test-TrustedPath $BackupDirectory -Recurse)) { throw "DNS backup directory failed trust verification: $BackupDirectory" }
    $manifestPath = Join-Path $BackupDirectory 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw "Missing DNS backup manifest: $manifestPath" }
    $actualHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($TrustedManifestSha256 -and ($actualHash -ine $TrustedManifestSha256)) { throw 'DNS backup manifest SHA-256 mismatch.' }
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($manifest.Kind -ne 'PaladwinDnsBackup') { throw 'Unsupported DNS backup manifest kind.' }
    foreach ($file in @($manifest.Files)) {
        $p = Join-Path $BackupDirectory ($file.Path.Replace('/', '\'))
        $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash
        if ($h -ine $file.SHA256) { throw "DNS backup integrity check failed: $($file.Path)" }
    }
    [PSCustomObject]@{ Directory = $BackupDirectory; Manifest = $manifest; ManifestSha256 = $actualHash }
}

# Easy verified DNS restore from a saved Backup-DnsConfiguration folder.
# Defaults to Preview only; pass -Apply to write zones, forwarders, and missing/changed records.
function Restore-DnsFromBackup {
    param(
        [Parameter(Mandatory = $true)][string]$BackupDirectory,
        [string]$TrustedManifestSha256,
        [switch]$Apply,
        [string]$ActionsFile
    )
    $verified = Test-DnsBackupBundle -BackupDirectory $BackupDirectory -TrustedManifestSha256 $TrustedManifestSha256
    $zones = @(Import-Clixml -LiteralPath (Join-Path $BackupDirectory 'zones.xml') -ErrorAction Stop)
    $forwarders = Import-Clixml -LiteralPath (Join-Path $BackupDirectory 'forwarders.xml') -ErrorAction Stop
    $zoneIndex = @(Get-Content -LiteralPath (Join-Path $BackupDirectory 'zone-index.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop)

    $plan = [Collections.Generic.List[object]]::new()
    Import-Module DnsServer -ErrorAction Stop
    $liveZones = @(Get-DnsServerZone -ComputerName localhost -ErrorAction Stop)
    foreach ($z in $zoneIndex) {
        $zDir = Join-Path $BackupDirectory "zone-$($z.ID)"
        $savedRecords = @(Import-Clixml -LiteralPath (Join-Path $zDir 'records.xml') -ErrorAction Stop)
        $liveZone = @($liveZones | Where-Object ZoneName -EQ $z.ZoneName)
        if (-not $liveZone.Count) {
            $plan.Add([PSCustomObject]@{ Kind = 'CreateZone'; Zone = $z.ZoneName; RecordCount = $savedRecords.Count })
        } else {
            $liveRecords = @(Get-DnsServerResourceRecord -ComputerName localhost -ZoneName $z.ZoneName -ErrorAction Stop)
            $liveFps = @($liveRecords | ForEach-Object { Get-DnsFullRecordFingerprint $_ })
            foreach ($rec in $savedRecords) {
                if ([string]$rec.RecordType -eq 'SOA') { continue }
                if ((Get-DnsFullRecordFingerprint $rec) -notin $liveFps) {
                    $plan.Add([PSCustomObject]@{ Kind = 'RestoreRecord'; Zone = $z.ZoneName; HostName = $rec.HostName; RecordType = [string]$rec.RecordType; Value = (Get-DnsRecordValue $rec); Record = $rec })
                }
            }
        }
    }

    if (-not $Apply) {
        return [PSCustomObject]@{ Applied = $false; BackupDirectory = $BackupDirectory; ManifestSha256 = $verified.ManifestSha256; PlannedActions = $plan.ToArray() }
    }
    if (-not (Test-PaladwinElevated)) { throw 'Applying DNS restore requires Administrator.' }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'DnsRestore' -Status 'Prepared' -Data @{ Backup = $BackupDirectory; Actions = $plan.Count } | Out-Null }

    foreach ($z in $zoneIndex) {
        $zoneObj = @($zones | Where-Object ZoneName -EQ $z.ZoneName) | Select-Object -First 1
        $liveZone = @(Get-DnsServerZone -ComputerName localhost -ErrorAction Stop | Where-Object ZoneName -EQ $z.ZoneName)
        if (-not $liveZone.Count -and $zoneObj -and $zoneObj.IsDsIntegrated) {
            Add-DnsServerPrimaryZone -ComputerName localhost -Name $z.ZoneName -ReplicationScope $zoneObj.ReplicationScope -DynamicUpdate $zoneObj.DynamicUpdate -ErrorAction Stop
        }
        $zDir = Join-Path $BackupDirectory "zone-$($z.ID)"
        $savedRecords = @(Import-Clixml -LiteralPath (Join-Path $zDir 'records.xml') -ErrorAction Stop)
        $liveRecords = @(Get-DnsServerResourceRecord -ComputerName localhost -ZoneName $z.ZoneName -ErrorAction Stop)
        $liveFps = @($liveRecords | ForEach-Object { Get-DnsFullRecordFingerprint $_ })
        foreach ($rec in $savedRecords) {
            if ([string]$rec.RecordType -eq 'SOA') { continue }
            if ((Get-DnsFullRecordFingerprint $rec) -notin $liveFps) {
                Add-DnsServerResourceRecord -ComputerName localhost -ZoneName $z.ZoneName -InputObject $rec -Force -ErrorAction Stop
            }
        }
    }
    $fwdIps = if ($forwarders -and $forwarders.PSObject.Properties['IPAddress'] -and $forwarders.IPAddress) { @($forwarders.IPAddress | ForEach-Object { [string]$_ } | Where-Object { $_ }) } else { @() }
    if ($fwdIps.Count) {
        Set-DnsServerForwarder -ComputerName localhost -IPAddress $fwdIps -ErrorAction Stop
    }
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'DnsRestore' -Status 'Completed' -Data @{ Backup = $BackupDirectory; Restored = $plan.Count } | Out-Null }
    [PSCustomObject]@{ Applied = $true; BackupDirectory = $BackupDirectory; ManifestSha256 = $verified.ManifestSha256; RestoredCount = $plan.Count }
}

# On-demand DNS drift check (manual trigger only to avoid periodic RAM/CPU overhead).
function Compare-DnsSnapshotWithCurrent {
    param([Parameter(Mandatory = $true)][string]$BackupDirectory)
    $null = Test-DnsBackupBundle -BackupDirectory $BackupDirectory
    $zoneIndex = @(Get-Content -LiteralPath (Join-Path $BackupDirectory 'zone-index.json') -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop)
    Import-Module DnsServer -ErrorAction Stop
    $diffs = [Collections.Generic.List[object]]::new()
    foreach ($z in $zoneIndex) {
        $saved = @(Import-Clixml -LiteralPath (Join-Path $BackupDirectory "zone-$($z.ID)\records.xml") -ErrorAction Stop)
        $live = @(Get-DnsServerResourceRecord -ComputerName localhost -ZoneName $z.ZoneName -ErrorAction Stop)
        $oldMap = @{}; foreach ($r in $saved) { $oldMap[(Get-DnsFullRecordFingerprint $r)] = $r }
        $newMap = @{}; foreach ($r in $live) { $newMap[(Get-DnsFullRecordFingerprint $r)] = $r }
        foreach ($k in $newMap.Keys) {
            if (-not $oldMap.ContainsKey($k)) {
                $r = $newMap[$k]
                $diffs.Add([PSCustomObject]@{ Change = 'Added'; Zone = $z.ZoneName; Name = $r.HostName; Type = [string]$r.RecordType; Value = (Get-DnsRecordValue $r) })
            }
        }
        foreach ($k in $oldMap.Keys) {
            if (-not $newMap.ContainsKey($k)) {
                $r = $oldMap[$k]
                $diffs.Add([PSCustomObject]@{ Change = 'Removed'; Zone = $z.ZoneName; Name = $r.HostName; Type = [string]$r.RecordType; Value = (Get-DnsRecordValue $r) })
            }
        }
    }
    return $diffs.ToArray()
}

function Set-DnsLoggingBaseline {
    param([string]$LogDirectory, [string]$ActionsFile)
    if (-not (Test-PaladwinElevated)) { throw 'Enabling DNS logging requires Administrator.' }
    Import-Module DnsServer -ErrorAction Stop
    $dir = if ($LogDirectory) { Initialize-PaladwinDirectory $LogDirectory -Private } else { Initialize-PaladwinDirectory "$env:SystemDrive\paladwin\logs\dns-debug" -Private }
    $logFile = Join-Path $dir 'dns-debug.log'
    # Note: Set-DnsServerDiagnostics -MaxMBFileSize expects bytes (104857600 = 100 MiB) despite its parameter name.
    Set-DnsServerDiagnostics -ComputerName localhost -All $true -EnableLoggingToFile $true -SaveLogsToPersistentStorage $true -LogFilePath $logFile -MaxMBFileSize 104857600 -ErrorAction Stop
    & "$env:SystemRoot\System32\wevtutil.exe" sl 'DNS Server' /ms:67108864 2>&1 | Out-Null
    $diag = Get-DnsServerDiagnostics -ComputerName localhost -ErrorAction Stop
    if ($ActionsFile) { Add-PaladwinAction -ActionsFile $ActionsFile -Kind 'DnsLogging' -Status 'Completed' -Data @{ LogFile = $diag.LogFilePath; EventLogLevel = $diag.EventLogLevel } | Out-Null }
    [PSCustomObject]@{ Enabled = $true; LogFilePath = [string]$diag.LogFilePath; EventLogLevel = $diag.EventLogLevel }
}

function Invoke-DnsQuickProbes {
    param([string]$DomainName, [string]$ServerAddress = '127.0.0.1')
    if (-not $DomainName) {
        try { Import-Module ActiveDirectory -ErrorAction Stop; $DomainName = (Get-ADDomain -Server localhost -ErrorAction Stop).DNSRoot }
        catch { return @([PSCustomObject]@{ Check = 'AD Domain Discovery'; Passed = $false; Details = $_.Exception.Message }) }
    }
    foreach ($t in @(
        @{ Name = "_ldap._tcp.dc._msdcs.$DomainName"; Type = 'SRV' },
        @{ Name = "_kerberos._tcp.dc._msdcs.$DomainName"; Type = 'SRV' }
    )) {
        foreach ($tcp in @($false, $true)) {
            $label = "$(if ($tcp) { 'TCP' } else { 'Default' }) $($t.Type) $($t.Name)"
            try {
                $opts = @{ Name = $t.Name; Type = $t.Type; Server = $ServerAddress; DnsOnly = $true; NoHostsFile = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
                if ($tcp) { $opts['TcpOnly'] = $true }
                $ans = @(Resolve-DnsName @opts)
                $vals = @($ans | Where-Object Type -EQ $t.Type | ForEach-Object { "$($_.NameTarget):$($_.Port)" })
                [PSCustomObject]@{ Check = $label; Passed = ($vals.Count -gt 0); Details = ($vals -join ', ') }
            } catch {
                [PSCustomObject]@{ Check = $label; Passed = $false; Details = $_.Exception.Message }
            }
        }
    }
}

Export-ModuleMember -Function @(
    'Test-DnsHostLabel',
    'Get-DnsDomainInput',
    'Get-DnsRecoveryNetwork',
    'Test-DnsCompetitionAddress',
    'Get-DnsDomainContext',
    'New-DnsRecoveryConfiguration',
    'Get-DnsRecordValue',
    'Get-DnsNodeFingerprint',
    'Get-DnsFullRecordFingerprint',
    'Get-DnsRecoverySnapshot',
    'Get-DnsManagedZonePlan',
    'Get-DnsManagedRecordPlan',
    'Get-DnsRecordDisposition',
    'Get-DnsUnrelatedRecordPlan',
    'Enable-DnsRecoveryServices',
    'Invoke-DnsRecoveryPlan',
    'Invoke-DnsDiagBasic',
    'Get-DnsStatusSummary',
    'Backup-DnsConfiguration',
    'Test-DnsBackupBundle',
    'Restore-DnsFromBackup',
    'Compare-DnsSnapshotWithCurrent',
    'Set-DnsLoggingBaseline',
    'Invoke-DnsQuickProbes'
)
