#Requires -Version 5.1

Set-StrictMode -Version Latest

function Get-TrustedOwnerSids {
    $currentSid = $null
    try {
        if ($IsWindows -or $env:OS -eq 'Windows_NT') {
            $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        }
    } catch {}
    @('S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
        $currentSid) | Where-Object { $_ }
}

function Test-PaladwinWindows {
    return ($env:OS -eq 'Windows_NT' -or (Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue))
}

function Test-PaladwinElevated {
    if (-not (Test-PaladwinWindows)) { return $false }
    try {
        $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Test-TrustedPath {
    param([string]$Path, [switch]$Recurse)
    if (-not (Test-PaladwinWindows)) { return (Test-Path -LiteralPath $Path) }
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

function Initialize-PaladwinDirectory {
    param([string]$Path, [switch]$Private)
    $fullPath = [IO.Path]::GetFullPath($Path)
    if (-not (Test-PaladwinWindows)) {
        $null = New-Item -ItemType Directory -Path $fullPath -Force -ErrorAction Stop
        return $fullPath
    }
    $parent = [IO.DirectoryInfo]::new($fullPath)
    $trustedOwners = @(Get-TrustedOwnerSids)
    while ($parent -and $parent.Parent) {
        if (Test-Path -LiteralPath $parent.FullName) {
            $existing = Get-Item -LiteralPath $parent.FullName -Force -ErrorAction Stop
            if (-not $existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Refusing linked/non-directory workspace: $($parent.FullName)"
            }
            $owner = (Get-Acl -LiteralPath $parent.FullName -ErrorAction Stop).GetOwner([Security.Principal.SecurityIdentifier]).Value
            if ($owner -notin $trustedOwners) { throw "Untrusted workspace owner at $($parent.FullName). Use an Administrator-owned directory." }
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
    return $fullPath
}

function Test-MicrosoftSignedBinary {
    param([string]$Path)
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        return ($signature.Status -eq 'Valid' -and $signature.SignerCertificate -and
            $signature.SignerCertificate.Subject -match '(?:^|,\s*)O=Microsoft Corporation(?:,|$)')
    } catch { return $false }
}

function ConvertTo-PaladwinSafeText {
    param([string]$Text, [switch]$SingleLine)
    if ($null -eq $Text) { return '' }
    $clean = [regex]::Replace($Text, '\x1B\[[0-?]*[ -/]*[@-~]', '')
    $clean = [regex]::Replace($clean, '[\x00-\x08\x0B-\x1F\x7F\u202A-\u202E\u2066-\u2069]', '')
    if ($SingleLine) {
        $clean = ($clean -replace '[\r\n]+', ' ').Trim()
    }
    return $clean
}

function Get-PaladwinWorkspace {
    param([string]$RootDirectory)
    $base = if ($RootDirectory) {
        $RootDirectory
    } elseif (Test-PaladwinWindows) {
        Join-Path $env:SystemDrive 'paladwin'
    } else {
        Join-Path ([IO.Path]::GetTempPath()) 'paladwin-work'
    }
    $logsDir = Initialize-PaladwinDirectory (Join-Path $base 'logs') -Private
    $backupsDir = Initialize-PaladwinDirectory (Join-Path $base 'backups') -Private
    $quarantineDir = Initialize-PaladwinDirectory (Join-Path $base 'Quarantine') -Private
    $downloadsDir = Initialize-PaladwinDirectory (Join-Path $base 'downloads') -Private
    $actionsFile = Join-Path $logsDir 'paladwin-actions.jsonl'
    if (-not (Test-Path -LiteralPath $actionsFile)) {
        $null = New-Item -ItemType File -Path $actionsFile -Force -ErrorAction Stop
    }
    $configFile = Join-Path $logsDir 'paladwin-config.json'
    [PSCustomObject]@{
        BaseDirectory       = $base
        LogsDirectory       = $logsDir
        BackupsDirectory    = $backupsDir
        QuarantineDirectory = $quarantineDir
        DownloadsDirectory  = $downloadsDir
        ActionsFile         = $actionsFile
        ConfigFile          = $configFile
    }
}

function Save-PaladwinConfig {
    param(
        [Parameter(Mandatory = $true)][string]$ConfigFile,
        [Parameter(Mandatory = $true)]$SessionContext
    )
    $parent = Split-Path -Parent $ConfigFile
    if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $parent -Force -ErrorAction Stop
    }
    $payload = [ordered]@{
        HostName     = [string]$SessionContext.HostProfile.HostName
        Profile      = [string]$SessionContext.Profile
        InternalCidr = [string]$SessionContext.InternalCidr
        DomainName   = [string]$SessionContext.DomainName
        WebProbeUrl  = [string]$SessionContext.WebProbeUrl
        SavedUtc     = [DateTimeOffset]::UtcNow.ToString('o')
    }
    $payload | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $ConfigFile -Encoding UTF8 -ErrorAction Stop
    return $ConfigFile
}

function Get-PaladwinConfig {
    param([Parameter(Mandatory = $true)][string]$ConfigFile)
    if (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) { return $null }
    try {
        $raw = Get-Content -LiteralPath $ConfigFile -Raw -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) { return $null }
        $cfg = $raw | ConvertFrom-Json -ErrorAction Stop
        if (-not $cfg.InternalCidr) { return $null }
        $null = Resolve-PaladwinNetworkCidr ([string]$cfg.InternalCidr)
        [PSCustomObject]@{
            HostName     = [string]$cfg.HostName
            Profile      = [string]$cfg.Profile
            InternalCidr = [string]$cfg.InternalCidr
            DomainName   = [string]$cfg.DomainName
            WebProbeUrl  = [string]$cfg.WebProbeUrl
            SavedUtc     = [string]$cfg.SavedUtc
        }
    } catch {
        Write-Warning "Ignoring unreadable Paladwin config at ${ConfigFile}: $($_.Exception.Message)"
        return $null
    }
}

function Add-PaladwinAction {
    param(
        [Parameter(Mandatory = $true)][string]$ActionsFile,
        [Parameter(Mandatory = $true)][string]$Kind,
        [Parameter(Mandatory = $true)][string]$Status,
        [object]$Data
    )
    $entry = [PSCustomObject]@{
        TimestampUtc = [DateTimeOffset]::UtcNow.ToString('o')
        Kind         = $Kind
        Status       = $Status
        Data         = $Data
    }
    $json = $entry | ConvertTo-Json -Depth 20 -Compress
    Add-Content -LiteralPath $ActionsFile -Value $json -Encoding UTF8 -ErrorAction Stop
    return $entry
}

function ConvertTo-IPv4Number {
    param([ipaddress]$Address)
    $number = [long]0
    foreach ($octet in $Address.GetAddressBytes()) { $number = $number * 256 + $octet }
    return $number
}

function ConvertFrom-IPv4Number {
    param([long]$Number)
    '{0}.{1}.{2}.{3}' -f ($Number -shr 24), (($Number -shr 16) -band 255), (($Number -shr 8) -band 255), ($Number -band 255)
}

# Shared CIDR parser used across Firewall, DNS, and Session initialization (/8, /16, /24).
function Resolve-PaladwinNetworkCidr {
    param([Parameter(Mandatory = $true)][string]$NetworkCidr)
    if ($NetworkCidr.Trim() -notmatch '^([^/]+)/(8|16|24)$') {
        throw 'Enter the IPv4 network address followed by /8, /16 or /24.'
    }
    $base = $Matches[1]
    $prefix = [int]$Matches[2]
    $ip = $null
    if (-not [ipaddress]::TryParse($base, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork' -or $ip.ToString() -cne $base) {
        throw 'Enter a dotted-decimal IPv4 network address.'
    }
    $octets = $ip.GetAddressBytes()
    $netOctets = [int]($prefix / 8)
    $first = ConvertTo-IPv4Number $ip
    $size = [long]1 -shl (32 - $prefix)
    if ($first % $size) { throw "Host bits must be zero in a /$prefix network address." }
    $last = $first + $size - 1
    $outside = @(
        if ($first -gt 0) { "0.0.0.0-$(ConvertFrom-IPv4Number ($first - 1))" }
        if ($last -lt [uint32]::MaxValue) { "$(ConvertFrom-IPv4Number ($last + 1))-255.255.255.255" }
        '::/0'
    )
    $reverse = (($octets[($netOctets - 1)..0]) -join '.') + '.in-addr.arpa'
    $baseAddress = if ($prefix -eq 24) { "$($octets[0]).$($octets[1]).$($octets[2]).0" } elseif ($prefix -eq 16) { "$($octets[0]).$($octets[1]).0.0" } else { "$($octets[0]).0.0.0" }
    $broadcast = if ($prefix -eq 24) { "$($octets[0]).$($octets[1]).$($octets[2]).255" } elseif ($prefix -eq 16) { "$($octets[0]).$($octets[1]).255.255" } else { "$($octets[0]).255.255.255" }

    [PSCustomObject]@{
        NetworkId        = "$base/$prefix"
        PrefixLength     = $prefix
        NetworkOctets    = $netOctets
        AddressPrefix    = (($octets[0..($netOctets - 1)]) -join '.') + '.'
        ReverseZone      = $reverse
        BaseAddress      = $baseAddress
        BroadcastAddress = $broadcast
        First            = $first
        Last             = $last
        OutsideAddresses = $outside
    }
}

# Detect the AD-DNS competition role. MSSQL support is commented out while Paladwin is AD-DNS exclusive.
function Get-PaladwinServerRole {
    param(
        [object]$OsInfo,
        [object[]]$Services,
        [bool]$HasSqlProcess,
        [bool]$AdcsWebInstalled
    )
    $dc = ($OsInfo -and $OsInfo.ProductType -eq 2) -or ('NTDS' -in @($Services | Select-Object -ExpandProperty Name))
    $engines = @($Services | Where-Object { $_.Name -eq 'MSSQLSERVER' -or $_.Name -like 'MSSQL$*' } | Select-Object -ExpandProperty Name)
    $sql = $engines.Count -gt 0 -or $HasSqlProcess
    if (-not $dc) {
        if ($sql) {
            throw 'MSSQL support is currently disabled; Paladwin is exclusive to AD-DNS domain controllers for now.'
        }
        throw 'Could not identify an AD-DNS domain controller.'
    }
    # Disabled while AD-DNS exclusive:
    # if ($dc -and $sql) {
    #     throw 'Detected both a domain controller and a SQL engine. Paladwin requires separate AD-DNS and MSSQL hosts.'
    # }
    # if (-not ($dc -or $sql)) {
    #     throw 'Could not identify an AD-DNS domain controller or MSSQL database engine.'
    # }
    [PSCustomObject]@{
        Profile            = 'AD-DNS' # if ($dc) { 'AD-DNS' } else { 'MSSQL' }
        IsDomainController = $dc
        IsSqlServer        = $false   # $sql
        AdcsWeb            = $AdcsWebInstalled
        SqlEngineNames     = @()      # $engines
        SqlTcpPorts        = @()      # @('1433')
        SqlBrowser         = $false
    }
}

function Get-PaladwinHostProfile {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $services = @(Get-Service -ErrorAction Stop)
    $hasSqlProc = [bool](Get-Process -Name sqlservr -ErrorAction SilentlyContinue)
    $adcsWeb = $false
    if ($os.ProductType -eq 2 -or 'NTDS' -in $services.Name) {
        try { $adcsWeb = [bool](Get-WindowsFeature -Name ADCS-Web-Enrollment -ErrorAction Stop).Installed } catch {}
    }
    $role = Get-PaladwinServerRole -OsInfo $os -Services $services -HasSqlProcess $hasSqlProc -AdcsWebInstalled $adcsWeb
    $hasDns = [bool]($services | Where-Object Name -EQ 'DNS')

    # Avoid Get-NetIPConfiguration: on Server 2022 it trips Set-StrictMode -Version Latest with missing "ifIndex".
    $ipv4s = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_ -and $_.IPAddress -and $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
        ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" })
    $gws = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
        Where-Object { $_ -and $_.PSObject.Properties['NextHop'] -and $_.NextHop -and $_.NextHop -ne '0.0.0.0' } |
        ForEach-Object { $_.NextHop } | Select-Object -Unique)
    $dnsList = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_ -and $_.PSObject.Properties['ServerAddresses'] -and $_.ServerAddresses } |
        ForEach-Object { $_.ServerAddresses } | Where-Object { $_ } | Select-Object -Unique)

    $procMap = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $procMap[[int]$p.Id] = $p.ProcessName }
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort, LocalAddress | ForEach-Object {
        [PSCustomObject]@{
            LocalAddress = $_.LocalAddress
            LocalPort    = $_.LocalPort
            Process      = if ($procMap.ContainsKey([int]$_.OwningProcess)) { $procMap[[int]$_.OwningProcess] } else { [string]$_.OwningProcess }
        }
    })
    $connections = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Where-Object { $_.RemoteAddress -notin @('127.0.0.1', '::1') } |
        Sort-Object LocalPort, RemoteAddress | ForEach-Object {
            [PSCustomObject]@{
                LocalAddress  = $_.LocalAddress
                LocalPort     = $_.LocalPort
                RemoteAddress = $_.RemoteAddress
                RemotePort    = $_.RemotePort
                Process       = if ($procMap.ContainsKey([int]$_.OwningProcess)) { $procMap[[int]$_.OwningProcess] } else { [string]$_.OwningProcess }
            }
        })

    [PSCustomObject]@{
        HostName           = $env:COMPUTERNAME
        Domain             = $cs.Domain
        Profile            = $role.Profile
        IsDomainController = $role.IsDomainController
        IsSqlServer        = $role.IsSqlServer
        IsDomainJoined     = ($role.IsDomainController -or [bool]$cs.PartOfDomain)
        HasDnsRole         = $hasDns
        AdcsWeb            = $role.AdcsWeb
        SqlEngineNames     = $role.SqlEngineNames
        SqlTcpPorts        = $role.SqlTcpPorts
        SqlBrowser         = $role.SqlBrowser
        IsElevated         = (Test-PaladwinElevated)
        OS                 = $os.Caption
        PSVersion          = $PSVersionTable.PSVersion.ToString()
        IPv4Addresses      = $ipv4s
        Gateways           = $gws
        DnsServers         = $dnsList
        ListeningPorts     = $listeners
        ActiveConnections  = $connections
        ConnectionsCount   = $connections.Count
    }
}

# Build a persistent session context so CIDR, role settings, and targets stay unified across all modules.
function New-PaladwinSessionContext {
    param(
        [Parameter(Mandatory = $true)]$HostProfile,
        [Parameter(Mandatory = $true)][string]$InternalCidr,
        [string]$DomainName,
        [string[]]$SqlTcpPorts = @('1433'),
        [bool]$SqlBrowser = $false,
        [string]$WebProbeUrl = ''
    )
    $network = Resolve-PaladwinNetworkCidr $InternalCidr
    # MSSQL disabled while Paladwin is AD-DNS exclusive:
    # if ($HostProfile.Profile -eq 'MSSQL') {
    #     $invalid = @($SqlTcpPorts | Where-Object { $_ -notmatch '^\d{1,5}$' -or [int]$_ -lt 1 -or [int]$_ -gt 65535 -or [int]$_ -eq 9389 })
    #     if ($invalid.Count) { throw 'Invalid SQL TCP port (1-65535, excluding 9389).' }
    # }
    $resolvedDomain = if ($DomainName) { $DomainName.Trim().TrimEnd('.').ToLowerInvariant() } elseif ($HostProfile.Domain) { $HostProfile.Domain.ToLowerInvariant() } else { '' }
    $HostProfile.SqlTcpPorts = @()
    $HostProfile.SqlBrowser = $false

    [PSCustomObject]@{
        HostProfile  = $HostProfile
        Profile      = $HostProfile.Profile
        Network      = $network
        InternalCidr = $network.NetworkId
        DomainName   = $resolvedDomain
        # SqlTcpPorts  = @($SqlTcpPorts)
        # SqlBrowser   = $SqlBrowser
        WebProbeUrl  = $WebProbeUrl.Trim()
        CreatedUtc   = [DateTimeOffset]::UtcNow.ToString('o')
    }
}

function Get-PaladwinBackups {
    param([Parameter(Mandatory = $true)][string]$BackupsDirectory)
    if (-not (Test-Path -LiteralPath $BackupsDirectory -PathType Container)) { return @() }
    $items = [Collections.Generic.List[object]]::new()
    foreach ($dir in @(Get-ChildItem -LiteralPath $BackupsDirectory -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending)) {
        $kind = if ($dir.Name -like 'dns-*') { 'DNS' } elseif ($dir.Name -like 'winrm-*') { 'WinRM' } elseif ($dir.Name -like 'ad-*' -or $dir.Name -like 'gpo-*') { 'AD' } else { 'Other' }
        $items.Add([PSCustomObject]@{ Kind = $kind; Name = $dir.Name; Path = $dir.FullName; Modified = $dir.LastWriteTime })
    }
    foreach ($wfw in @(Get-ChildItem -LiteralPath $BackupsDirectory -Filter '*.wfw' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTimeUtc -Descending)) {
        $items.Add([PSCustomObject]@{ Kind = 'Firewall'; Name = $wfw.Name; Path = $wfw.FullName; Modified = $wfw.LastWriteTime })
    }
    return $items.ToArray()
}

function Get-PaladwinRecentActions {
    param(
        [Parameter(Mandatory = $true)][string]$ActionsFile,
        [int]$Limit = 30
    )
    if (-not (Test-Path -LiteralPath $ActionsFile -PathType Leaf)) { return @() }
    $lines = @(Get-Content -LiteralPath $ActionsFile -Tail ([Math]::Max(1, $Limit)) -ErrorAction SilentlyContinue)
    $items = [Collections.Generic.List[object]]::new()
    for ($i = $lines.Count - 1; $i -ge 0; $i--) {
        $raw = $lines[$i]
        if ([string]::IsNullOrWhiteSpace($raw)) { continue }
        try {
            $obj = $raw | ConvertFrom-Json -ErrorAction Stop
            $items.Add([PSCustomObject]@{
                TimeUtc = [string]$obj.TimestampUtc
                Kind    = [string]$obj.Kind
                Status  = [string]$obj.Status
                Raw     = $raw
            })
        } catch {
            $items.Add([PSCustomObject]@{ TimeUtc = ''; Kind = 'Unparsed'; Status = 'WARN'; Raw = $raw })
        }
    }
    return $items.ToArray()
}

Export-ModuleMember -Function @(
    'Get-TrustedOwnerSids',
    'Test-PaladwinWindows',
    'Test-PaladwinElevated',
    'Test-TrustedPath',
    'Initialize-PaladwinDirectory',
    'Test-MicrosoftSignedBinary',
    'ConvertTo-PaladwinSafeText',
    'Get-PaladwinWorkspace',
    'Add-PaladwinAction',
    'ConvertTo-IPv4Number',
    'ConvertFrom-IPv4Number',
    'Resolve-PaladwinNetworkCidr',
    'Get-PaladwinServerRole',
    'Get-PaladwinHostProfile',
    'New-PaladwinSessionContext',
    'Get-PaladwinBackups',
    'Get-PaladwinRecentActions',
    'Save-PaladwinConfig',
    'Get-PaladwinConfig'
)
