#Requires -Version 5.1
<#
.SYNOPSIS
Manual AD, DNS, GPO and host configuration backups with integrity verification.
.DESCRIPTION
Run without arguments for the backup menu. No services are repaired or restarted.
Auto backs up Host plus AD/GPO on a DC and DNS when the local DNS Server role exists.
AD exports are inventories: passwords, original account identities and a consistent
AD database are not recoverable from CSV/CLIXML. Use the separate system-state action
for Windows Server Backup. It requires a dedicated local backup volume and confirmation.
Every configuration run gets its own protected directory, manifest, progress journal,
SHA-256 file inventory and restore notes. Failed components produce a Partial bundle.
Verify checks bytes; it does not certify a usable restore or a healthy source host.
Retain the manifest hash and at least one backup copy independently/off-host.
No scheduling, automatic pruning, service repair or automatic restore is performed.
.NOTES
Version: 2.0 - manual backup redesign. Existing service-baseline JSON is not imported.
.EXAMPLE
.\shed-recovery.ps1
.EXAMPLE
.\shed-recovery.ps1 -Action Backup -Components AD,DNS,GPO,Host -BackupRoot E:\ShedBackups
.EXAMPLE
.\shed-recovery.ps1 -Action Verify -BundlePath E:\ShedBackups\RUN -TrustedManifestSha256 HASH
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu','Backup','Verify','Compare','SystemState')][string]$Action='Menu',
    [ValidateSet('Auto','AD','DNS','GPO','Host')][string[]]$Components=@('Auto'),
    [string]$BackupRoot='C:\Tools\backups\recovery',
    [string]$BundlePath,[string]$CompareWith,
    [ValidatePattern('^[a-fA-F0-9]{64}$')][string]$TrustedManifestSha256,
    [string]$SystemStateTarget
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'

function Write-RecoveryLog {
    param([string]$Message, [ValidateSet('INFO','WARN','ERROR','SUCCESS')][string]$Level='INFO')
    $color = @{INFO='White';WARN='Yellow';ERROR='Red';SUCCESS='Green'}[$Level]
    Write-Host "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Level] $Message" -ForegroundColor $color -BackgroundColor Black
}
function Read-RecoveryChoice {
    param([string]$Prompt, [string[]]$Choices, [string]$Default='F')
    do {
        $value = (Read-Host "$Prompt (Enter = $Default)").Trim().ToUpperInvariant()
        if (-not $value) { $value=$Default }
    } while ($value -notin $Choices)
    return $value
}

function Get-TrustedOwnerSids {
    @('S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
        [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
}

# Check ownership, write permissions, and every ancestor without following links.
# A trusted signature alone cannot prevent DLL loading from a writable directory.
function Test-TrustedPath {
    param([string]$Path, [switch]$Recurse)
    try {
        $trusted = @(Get-TrustedOwnerSids)
        $writeRights = [Security.AccessControl.FileSystemRights]'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership'
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        $pending = [Collections.Generic.Stack[object]]::new()
        $pending.Push($item)
        if ($Recurse -and $item.PSIsContainer) {
            # Enumerate manually: do not recurse through a junction before checking it.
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
        # Drive-root create-folder permissions do not grant access to existing
        # protected children. Check every directory below the drive root.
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

# Create a directory with an explicit ACL before writing tools or sensitive reports.
# Reject linked paths/foreign ownership; retain existing directory contents.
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
    if (Test-Path -LiteralPath $fullPath) {
        if (-not (Test-TrustedPath $fullPath)) {throw "Unsafe existing backup directory: $fullPath"}
    } else {
        $existingParent=[IO.Directory]::GetParent($fullPath)
        while ($existingParent -and -not (Test-Path -LiteralPath $existingParent.FullName)) {$existingParent=$existingParent.Parent}
        if ($existingParent -and $existingParent.Parent -and -not (Test-TrustedPath $existingParent.FullName)) {throw 'Backup parent is writable by an untrusted principal.'}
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

function Write-BackupJson {
    param([string]$Path, $Value)
    $temporary=$Path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
    try {
        [IO.File]::WriteAllText($temporary,(ConvertTo-Json -InputObject $Value -Depth 30),(New-Object Text.UTF8Encoding($false)))
        if (Test-Path -LiteralPath $Path) {[IO.File]::Replace($temporary,$Path,[NullString]::Value)} else {[IO.File]::Move($temporary,$Path)}
    } finally {if (Test-Path -LiteralPath $temporary) {Remove-Item -LiteralPath $temporary -Force -ErrorAction Stop}}
}
function Read-BackupJson {
    param([string]$Path)
    Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
}
function Test-BackupChildPath {
    param([string]$Path,[string]$Root)
    $full=[IO.Path]::GetFullPath($Path)
    $prefix=[IO.Path]::GetFullPath($Root).TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
    $full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)
}
function Get-BackupFiles {
    param([string]$Directory)
    $pending=New-Object 'Collections.Generic.Stack[string]';$pending.Push($Directory)
    while ($pending.Count) {
        $path=$pending.Pop()
        $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw "Linked backup content is not supported: $path"}
        if ($item.PSIsContainer) {
            foreach ($child in @(Get-ChildItem -LiteralPath $path -Force -ErrorAction Stop)) {$pending.Push($child.FullName)}
        } else {$item}
    }
}
function Get-BackupInventory {
    param([string]$Directory)
    foreach ($file in @(Get-BackupFiles $Directory | Sort-Object FullName)) {
        $relative=$file.FullName.Substring([IO.Path]::GetFullPath($Directory).TrimEnd('\','/').Length+1)
        if ($relative -in @('manifest.json','manifest.sha256')) {continue}
        $length=$file.Length;$modified=$file.LastWriteTimeUtc
        $hash=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
        $after=Get-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
        if ($after.Length -ne $length -or $after.LastWriteTimeUtc -ne $modified) {throw "File changed while hashing: $relative"}
        [pscustomobject]@{Path=$relative.Replace('\','/');Length=$length;SHA256=$hash}
    }
}
function Test-BackupBundle {
    param([string]$Directory,[string]$TrustedManifestSha256)
    $Directory=[IO.Path]::GetFullPath($Directory)
    $root=Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if (-not $root.PSIsContainer -or ($root.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Choose an ordinary backup directory.'}
    # Read/hash the same manifest bytes. An independently retained hash provides provenance.
    $manifestPath=Join-Path $Directory manifest.json
    if ((Get-Item -LiteralPath $manifestPath -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Linked manifest rejected.'}
    $bytes=[IO.File]::ReadAllBytes($manifestPath);$algorithm=[Security.Cryptography.SHA256]::Create()
    try {$digest=([BitConverter]::ToString($algorithm.ComputeHash($bytes))).Replace('-','')} finally {$algorithm.Dispose()}
    if ($TrustedManifestSha256 -and ($TrustedManifestSha256 -notmatch '^[a-fA-F0-9]{64}$' -or $digest -ne $TrustedManifestSha256)) {throw 'Manifest does not match the independently retained SHA-256.'}
    $manifest=[Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop
    if ($manifest.SchemaVersion -ne 2 -or $manifest.Kind -ne 'ShedConfigurationBackup') {throw 'Unsupported backup format; legacy service baselines are not backup bundles.'}
    $actual=@(Get-BackupInventory $Directory)
    $map=@{};foreach ($file in $actual) {$map[$file.Path]=$file}
    $seen=New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($file in @($manifest.Files)) {
        if (-not $file.Path -or [IO.Path]::IsPathRooted($file.Path) -or $file.Path -match '(^|[\\/])\.\.([\\/]|$)|:' -or -not (Test-BackupChildPath (Join-Path $Directory $file.Path) $Directory)) {throw 'Unsafe path in backup manifest.'}
        if (-not $seen.Add($file.Path)) {throw 'Duplicate path in backup manifest.'}
        if (-not $map.ContainsKey($file.Path)) {throw "Missing backup file: $($file.Path)"}
        if ($file.SHA256 -notmatch '^[a-fA-F0-9]{64}$' -or $map[$file.Path].SHA256 -ne $file.SHA256 -or $map[$file.Path].Length -ne $file.Length) {throw "Backup integrity failed: $($file.Path)"}
    }
    if ($seen.Count -ne $actual.Count) {throw 'Unlisted files exist in the backup bundle.'}
    if ($actual.Count -eq 0) {throw 'The backup bundle contains no artifacts.'}
    [pscustomobject]@{Directory=$Directory;Manifest=$manifest;ManifestSHA256=$digest;ProvenanceChecked=[bool]$TrustedManifestSha256;FileCount=$actual.Count;IntegrityVerified=$true}
}
function Compare-BackupBundles {
    param([string]$Before,[string]$After)
    $left=Test-BackupBundle $Before;$right=Test-BackupBundle $After
    if ($left.Manifest.Host.MachineGuid -ne $right.Manifest.Host.MachineGuid) {throw 'Choose two bundles from the same machine.'}
    $old=@{};$new=@{}
    foreach ($file in $left.Manifest.Files) {$old[$file.Path]=$file.SHA256}
    foreach ($file in $right.Manifest.Files) {$new[$file.Path]=$file.SHA256}
    foreach ($name in @(@($old.Keys)+@($new.Keys) | Sort-Object -Unique)) {
        $change=if (-not $old.ContainsKey($name)) {'Added'} elseif (-not $new.ContainsKey($name)) {'Removed'} elseif ($old[$name] -ne $new[$name]) {'Changed'} else {'Unchanged'}
        [pscustomobject]@{Path=$name;Change=$change}
    }
}
function Invoke-BackupStep {
    param($Context,[string]$Name,[scriptblock]$Action)
    $started=[DateTime]::UtcNow.ToString('o')
    try {& $Action | Out-Null;$status='Complete';$detail=''} catch {$status='Failed';$detail=$_.Exception.Message}
    $Context.Results.Add([pscustomobject]@{Name=$Name;Status=$status;StartedUtc=$started;FinishedUtc=[DateTime]::UtcNow.ToString('o');Detail=$detail})
    Write-BackupJson (Join-Path $Context.Directory progress.json) $Context.Results.ToArray()
    Write-RecoveryLog "$Name : $status $detail" $(if ($status -eq 'Failed') {'ERROR'} else {'SUCCESS'})
}
function Save-BackupData {
    param([string]$Directory,[string]$Name,[AllowEmptyCollection()][object[]]$Records=@())
    Export-Clixml -LiteralPath (Join-Path $Directory ($Name+'.xml')) -InputObject @($Records) -Depth 30 -Encoding UTF8 -ErrorAction Stop
    # Flattening is for inspection; CLIXML retains the structured records.
    if ($Records.Count) {$Records | Export-Csv -LiteralPath (Join-Path $Directory ($Name+'.csv')) -NoTypeInformation -Encoding UTF8 -ErrorAction Stop}
}
function Export-BackupAD {
    param([string]$Directory)
    Import-Module ActiveDirectory -ErrorAction Stop
    $domain=Get-ADDomain -Server $env:COMPUTERNAME -ErrorAction Stop
    $server=$env:COMPUTERNAME
    Save-BackupData $Directory domain @($domain)
    Save-BackupData $Directory forest @((Get-ADForest -Server $server -ErrorAction Stop))
    $properties=@('DisplayName','GivenName','Surname','UserPrincipalName','Description','Enabled','MemberOf','PrimaryGroupID','HomeDirectory','HomeDrive','ProfilePath','ScriptPath','PasswordLastSet','PasswordNeverExpires','CannotChangePassword','AccountExpirationDate','ServicePrincipalName','SIDHistory','adminCount','ProtectedFromAccidentalDeletion')
    $users=@(Get-ADUser -Filter * -Server $server -Properties $properties -ErrorAction Stop | Sort-Object DistinguishedName)
    Save-BackupData $Directory users $users
    Save-BackupData $Directory groups @(Get-ADGroup -Filter * -Server $server -Properties Members,MemberOf,Description,GroupCategory,GroupScope,ProtectedFromAccidentalDeletion -ErrorAction Stop | Sort-Object DistinguishedName)
    Save-BackupData $Directory computers @(Get-ADComputer -Filter * -Server $server -Properties DNSHostName,Enabled,MemberOf,OperatingSystem,ServicePrincipalName -ErrorAction Stop | Sort-Object DistinguishedName)
    Save-BackupData $Directory organizational-units @(Get-ADOrganizationalUnit -Filter * -Server $server -Properties gPLink,gPOptions,ProtectedFromAccidentalDeletion,Description -ErrorAction Stop | Sort-Object DistinguishedName)
    Save-BackupData $Directory containers-and-policy-links @(Get-ADObject -LDAPFilter '(|(objectClass=container)(objectClass=domainDNS))' -Server $server -Properties gPLink,gPOptions,Description -ErrorAction Stop | Sort-Object DistinguishedName)
    $configuration=(Get-ADRootDSE -Server $server -ErrorAction Stop).configurationNamingContext
    Save-BackupData $Directory sites-and-policy-links @(Get-ADObject -LDAPFilter '(objectClass=site)' -SearchBase $configuration -Server $server -Properties gPLink,gPOptions,Description -ErrorAction Stop | Sort-Object DistinguishedName)
    Save-BackupData $Directory domain-password-policy @((Get-ADDefaultDomainPasswordPolicy -Identity $domain.DistinguishedName -Server $server -ErrorAction Stop))
    Save-BackupData $Directory fine-grained-password-policies @(Get-ADFineGrainedPasswordPolicy -Filter * -Server $server -Properties AppliesTo -ErrorAction Stop)
    Save-BackupData $Directory recycle-bin-state @(Get-ADOptionalFeature -Identity 'Recycle Bin Feature' -Server $server -Properties EnabledScopes -ErrorAction Stop)
    Write-BackupJson (Join-Path $Directory counts.json) @{Users=$users.Count;DomainSID=$domain.DomainSID.Value;CapturedFrom=$server;PasswordsIncluded=$false;IdentityRestorableFromExports=$false}
}
function Export-BackupDNS {
    param([string]$Directory)
    Import-Module DnsServer -ErrorAction Stop
    $zones=@(Get-DnsServerZone -ComputerName localhost -ErrorAction Stop | Sort-Object ZoneName)
    Save-BackupData $Directory zones $zones
    Save-BackupData $Directory server-settings @((Get-DnsServerSetting -ComputerName localhost -All -ErrorAction Stop))
    Save-BackupData $Directory forwarders @((Get-DnsServerForwarder -ComputerName localhost -ErrorAction Stop))
    Save-BackupData $Directory root-hints @(Get-DnsServerRootHint -ComputerName localhost -ErrorAction Stop)
    $index=New-Object 'Collections.Generic.List[object]';$problems=New-Object 'Collections.Generic.List[string]'
    foreach ($zone in $zones) {
        $id=($index.Count+1).ToString('D4');$zonePath=Join-Path $Directory ('zone-'+$id)
        $null=New-Item -ItemType Directory -Path $zonePath -ErrorAction Stop
        $row=[pscustomobject]@{ID=$id;ZoneName=$zone.ZoneName;ZoneType=[string]$zone.ZoneType;IsDsIntegrated=[bool]$zone.IsDsIntegrated;Status='Complete';Detail=''}
        try {
            Save-BackupData $zonePath configuration @($zone)
            Save-BackupData $zonePath records @(Get-DnsServerResourceRecord -ComputerName localhost -ZoneName $zone.ZoneName -ErrorAction Stop | Sort-Object HostName,RecordType)
            # AD-integrated zone exports are troubleshooting artifacts, not AD replication backups.
            if ($zone.IsDsIntegrated) {
                $name='shed-backup-'+[guid]::NewGuid().ToString('N')+'.dns'
                $source=Join-Path (Join-Path $env:SystemRoot 'System32\dns') $name
                try {
                    Export-DnsServerZone -ComputerName localhost -Name $zone.ZoneName -FileName $name -ErrorAction Stop
                    if (-not (Test-TrustedPath $source)) {throw 'DNS export output has unsafe permissions or links.'}
                    Copy-Item -LiteralPath $source -Destination (Join-Path $zonePath zone-export.dns) -ErrorAction Stop
                } finally {if (Test-Path -LiteralPath $source) {Remove-Item -LiteralPath $source -Force -ErrorAction Stop}}
            } elseif ($zone.ZoneFile -and [IO.Path]::GetFileName($zone.ZoneFile) -eq $zone.ZoneFile) {
                $source=Join-Path (Join-Path $env:SystemRoot 'System32\dns') $zone.ZoneFile
                if (-not (Test-TrustedPath $source)) {throw 'File-backed zone path is unsafe or unavailable.'}
                Copy-Item -LiteralPath $source -Destination (Join-Path $zonePath zone-file.dns) -ErrorAction Stop
            }
        } catch {$row.Status='Failed';$row.Detail=$_.Exception.Message;$problems.Add($zone.ZoneName)}
        $index.Add($row)
        Write-BackupJson (Join-Path $Directory zone-index.json) $index.ToArray()
    }
    if ($problems.Count) {throw "Incomplete DNS zones: $($problems -join ', '). See zone-index.json."}
}
function Export-BackupGPO {
    param([string]$Directory)
    Import-Module GroupPolicy -ErrorAction Stop
    Import-Module ActiveDirectory -ErrorAction Stop
    $domain=Get-ADDomain -Server $env:COMPUTERNAME -ErrorAction Stop
    $policies=@(Get-GPO -All -Domain $domain.DNSRoot -Server $env:COMPUTERNAME -ErrorAction Stop)
    Save-BackupData $Directory policies $policies
    # Real Group Policy backups include the policy content needed by Restore-GPO.
    $backups=@(Backup-GPO -All -Domain $domain.DNSRoot -Server $env:COMPUTERNAME -Path $Directory -Comment 'Shed manual backup' -ErrorAction Stop)
    Save-BackupData $Directory backup-index $backups
    if ($policies.Count -ne $backups.Count) {throw 'Not every enumerated GPO produced a backup.'}
    Get-GPOReport -All -Domain $domain.DNSRoot -Server $env:COMPUTERNAME -ReportType Xml -Path (Join-Path $Directory report.xml) -ErrorAction Stop
}
function Invoke-BackupNative {
    param([string]$FilePath,[string[]]$Arguments)
    # Fixed executable paths; arguments are passed directly, never evaluated as code.
    & $FilePath @Arguments | Out-Host
    $code=$LASTEXITCODE
    if ($code -ne 0) {throw "$FilePath failed with exit code $code."}
}
function Export-BackupHost {
    param([string]$Directory)
    Save-BackupData $Directory services @(Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name,DisplayName,State,StartMode,StartName,PathName)
    Save-BackupData $Directory addresses @(Get-NetIPAddress -ErrorAction Stop | Sort-Object InterfaceIndex,IPAddress)
    Save-BackupData $Directory dns-client @(Get-DnsClientServerAddress -ErrorAction Stop)
    $firewall=Join-Path $Directory firewall.wfw
    Invoke-BackupNative (Join-Path $env:SystemRoot System32/netsh.exe) @('advfirewall','export',$firewall)
    if (-not (Test-Path -LiteralPath $firewall) -or (Get-Item -LiteralPath $firewall).Length -eq 0) {throw 'Firewall export was not produced.'}
    $hosts=Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (-not (Test-TrustedPath $hosts)) {throw 'Hosts file has unsafe permissions or links.'}
    Copy-Item -LiteralPath $hosts -Destination (Join-Path $Directory hosts) -ErrorAction Stop
}
function New-BackupBundle {
    param([string]$Root,[string[]]$SelectedComponents=@('Auto'))
    Assert-BackupRoot $Root
    Initialize-Directory $Root -Private
    $id=[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')+'-'+[guid]::NewGuid().ToString('N').Substring(0,8)
    $directory=Join-Path $Root $id;Initialize-Directory $directory -Private
    $computer=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $machineGuid=(Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid
    $isDC=$os.ProductType -eq 2
    $hasDNS=@(Get-Service -Name DNS -ErrorAction SilentlyContinue).Count -gt 0
    $selected=@($SelectedComponents | Select-Object -Unique)
    if ('Auto' -in $selected) {
        if ($selected.Count -ne 1) {throw 'Use Auto alone or an explicit component list.'}
        $selected=@('Host');if ($isDC) {$selected+=@('AD','GPO')};if ($hasDNS) {$selected+=@('DNS')}
    }
    $context=[pscustomobject]@{Directory=$directory;Results=(New-Object 'Collections.Generic.List[object]')}
    $started=[DateTime]::UtcNow.ToString('o')
    foreach ($component in $selected) {
        $componentPath=Join-Path $directory $component;Initialize-Directory $componentPath -Private
        Invoke-BackupStep $context $component {
            switch ($component) {
                AD {if (-not $isDC) {throw 'AD export must run on the local domain controller.'};Export-BackupAD $componentPath}
                DNS {if (-not $hasDNS) {throw 'The local DNS Server role was not detected.'};Export-BackupDNS $componentPath}
                GPO {if (-not $isDC) {throw 'GPO backup must run on the local domain controller.'};Export-BackupGPO $componentPath}
                Host {Export-BackupHost $componentPath}
                default {throw "Unknown backup component: $component"}
            }
        }
    }
    $notes=@'
This is a configuration backup, captured over the recorded time window, not an atomic AD database backup.
AD: users/groups/memberships/OUs/computers/password policies are structured inventories. No passwords, password hashes, or account secrets are exported. Recreating an account does not retain its SID/GUID. Use AD Recycle Bin when available, or a validated system-state backup and Microsoft's AD recovery procedure.
DNS: zone-index.json maps numbered folders to zone names. CLIXML preserves record data; CSV is for inspection. AD-integrated .dns exports are troubleshooting artifacts, not drop-in AD-integrated zone restores. Review records/settings and stage a restore on a lab DNS server before changing production.
GPO: the GPO folder contains Backup-GPO output and backup-index.xml. Restore-GPO -BackupId <reviewed-backup-ID> -Path <GPO-folder> restores a selected policy in its original domain. Review OU/domain/site links separately. Do not blindly restore all policies.
Host: firewall.wfw can be imported with netsh advfirewall import <path> from the local console after reviewing access consequences. Services, addresses and DNS-client records are inventories, not executable repair scripts. Hosts is a file copy.
Verify the bundle and compare its manifest SHA-256 with a copy held elsewhere before using it. Hashes stored only alongside the backup detect accidental damage, not malicious replacement of the whole bundle.
System-state backups are separate Windows Server Backup artifacts, not inside this directory. Preserve their version identifiers and full WindowsImageBackup tree. Do not move individual database files out of that tree. Validate restoration in an isolated lab before relying on them.
Keep at least one independently controlled/off-host copy. Local-only backups do not protect against loss of this machine or an administrator-level compromise. No automatic deletion, retention pruning, scheduling, or restore is performed by this script.
'@
    [IO.File]::WriteAllText((Join-Path $directory RESTORE.txt),$notes,(New-Object Text.UTF8Encoding($false)))
    $status=if (@($context.Results | Where-Object Status -eq Failed).Count) {'Partial'} else {'Complete'}
    $manifest=[ordered]@{SchemaVersion=2;Kind='ShedConfigurationBackup';ID=$id;Status=$status;StartedUtc=$started;FinishedUtc=[DateTime]::UtcNow.ToString('o');Host=@{Name=$env:COMPUTERNAME;MachineGuid=$machineGuid;Domain=$computer.Domain;OS=$os.Caption;Build=$os.BuildNumber;IsDomainController=$isDC};Components=$context.Results.ToArray();Files=@(Get-BackupInventory $directory);SystemStateIncluded=$false}
    Write-BackupJson (Join-Path $directory manifest.json) $manifest
    $hash=(Get-FileHash -LiteralPath (Join-Path $directory manifest.json) -Algorithm SHA256 -ErrorAction Stop).Hash
    [IO.File]::WriteAllText((Join-Path $directory manifest.sha256),$hash+"`r`n",(New-Object Text.UTF8Encoding($false)))
    $null=Test-BackupBundle $directory $hash
    Write-RecoveryLog "Configuration backup $status : $directory" $(if ($status -eq 'Complete') {'SUCCESS'} else {'WARN'})
    Write-RecoveryLog "Manifest SHA-256 (keep independently): $hash"
    [pscustomobject]@{Directory=$directory;Status=$status;ManifestSHA256=$hash;Results=$context.Results.ToArray()}
}
function Get-SystemStateArguments {
    param([string]$Target)
    if ($Target -notmatch '^[A-Za-z]:\\?$') {throw 'System-state target must be a dedicated local backup volume, for example E:.'}
    if ($Target.Substring(0,2) -ieq $env:SystemDrive) {throw 'Use a different backup volume from the operating-system volume.'}
    @('start','systemstatebackup',('-backupTarget:'+$Target.Substring(0,2)),'-quiet')
}
function Invoke-SystemStateBackup {
    param([string]$Target,[string]$Root)
    $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    if ($os.ProductType -eq 1) {throw 'System-state backup requires Windows Server.'}
    $arguments=@(Get-SystemStateArguments $Target)
    if (-not (Test-Path -LiteralPath ($Target.Substring(0,2)+'\'))) {throw 'Backup volume is unavailable.'}
    Import-Module ServerManager -ErrorAction Stop
    if (-not (Get-WindowsFeature Windows-Server-Backup -ErrorAction Stop).Installed) {throw 'Install the Windows Server Backup feature separately, then rerun.'}
    $exe=Join-Path $env:SystemRoot System32/wbadmin.exe
    if (-not (Test-TrustedPath $exe)) {throw 'wbadmin.exe has unsafe permissions or links.'}
    if ((Read-Host "Type BACKUP SYSTEM STATE TO $($Target.Substring(0,2).ToUpperInvariant()) to start the Windows Server Backup job") -cne "BACKUP SYSTEM STATE TO $($Target.Substring(0,2).ToUpperInvariant())") {return}
    # wbadmin controls its own catalog/retention. No format, scheduler, or recovery command is issued.
    Initialize-Directory $Root -Private
    $log=Join-Path $Root ('system-state-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')+'-'+[guid]::NewGuid().ToString('N')+'.log')
    & $exe @arguments 2>&1 | Tee-Object -FilePath $log | Out-Host
    $code=$LASTEXITCODE
    if ($code -ne 0) {throw "System-state backup failed (exit $code). Job output: $log"}
    $catalog=$log+'.catalog.txt'
    & $exe 'get' 'versions' ('-backupTarget:'+$Target.Substring(0,2)) 2>&1 | Tee-Object -FilePath $catalog | Out-Host
    if ($LASTEXITCODE -ne 0) {throw "Job completed, but the backup catalog could not be read. Check $log and the backup volume."}
    Write-RecoveryLog "Windows Server Backup completed. Preserve the catalog/version IDs: $catalog. This is not a tested restore." SUCCESS
}

function Assert-BackupRoot {
    param([string]$Root)
    if ($Root -notmatch '^[A-Za-z]:\\.+' -or $Root -match '^[A-Za-z]:\\?$') {throw 'Use a dedicated local backup directory below a drive root.'}
    foreach ($path in @($env:SystemRoot,$env:ProgramFiles,$env:ProgramData,$env:USERPROFILE)) {
        if (-not $path) {continue}
        if ([IO.Path]::GetFullPath($Root).TrimEnd('\') -eq $path.TrimEnd('\') -or (Test-BackupChildPath $path $Root) -or (Test-BackupChildPath $Root $env:SystemRoot)) {throw 'BackupRoot must not be a system/profile root, its ancestor, or inside Windows.'}
    }
    if ((Test-Path -LiteralPath $Root) -and -not (Test-TrustedPath $Root -Recurse)) {throw 'Backup destination contains unsafe permissions or links. Choose a new protected directory.'}
}
function Show-BackupVerification {
    param([string]$Path,[string]$TrustedHash)
    $result=Test-BackupBundle $Path $TrustedHash
    $result | Select-Object Directory,FileCount,IntegrityVerified,ProvenanceChecked,ManifestSHA256 | Format-List | Out-Host
    Write-RecoveryLog "Capture status: $($result.Manifest.Status); system state included: $($result.Manifest.SystemStateIncluded)"
    $result.Manifest.Components | Format-Table Name,Status,Detail -Wrap | Out-Host
    if (-not $result.ProvenanceChecked) {Write-RecoveryLog 'Byte integrity only: no independently retained manifest hash was supplied.' WARN}
    return $result.Manifest.Status -eq 'Complete'
}
$exitCode=0;$transcriptStarted=$false
try {
    if ($Action -in @('Verify','Compare')) {
        if (-not $BundlePath) {throw 'Supply BundlePath.'}
        if ($Action -eq 'Verify') {if (-not (Show-BackupVerification $BundlePath $TrustedManifestSha256)) {$exitCode=1}}
        else {if (-not $CompareWith) {throw 'Supply CompareWith.'};Compare-BackupBundles $BundlePath $CompareWith | Format-Table -AutoSize | Out-Host}
    } else {
        if ($env:OS -ne 'Windows_NT') {throw 'Backup creation requires an elevated Windows session. Verify and Compare can run elsewhere.'}
        if (-not [Environment]::Is64BitProcess) {throw 'Use 64-bit Windows PowerShell or PowerShell 7.'}
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
        if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Run as Administrator.'}
        Assert-BackupRoot $BackupRoot
        Initialize-Directory $BackupRoot -Private
        $logs=Join-Path $BackupRoot sessions;Initialize-Directory $logs -Private
        $logPath=Join-Path $logs ('session-'+[DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')+'-'+[guid]::NewGuid().ToString('N')+'.log')
        Start-Transcript -LiteralPath $logPath -ErrorAction Stop | Out-Null;$transcriptStarted=$true
$splash = @'

            ___                    +--------------------------------------------+
    `=/~~~~~   ~\                  |             shed-recovery.ps1              |
     | ,      ,_ `\_/~\-           |    made for MWCCDC 2026-27' qualifiers     |
     >/'>/ ~|||`\( ,~\-            |     v1.2 - post-invitationals updates      |
     |  |   `||   \;               |                                            |
\\\\//\\\/TX\\//\\\\|//            |  <------------ that's kayne                |
                                   +--------------------------------------------+
'@
Write-Host $splash -ForegroundColor Red -BackgroundColor Black
        Write-RecoveryLog 'Manual backup console: AD / DNS / GPO / host configuration. Service repair has been removed.'
        if ($Action -eq 'Backup') {$result=New-BackupBundle $BackupRoot $Components;if ($result.Status -ne 'Complete') {$exitCode=1}}
        elseif ($Action -eq 'SystemState') {Invoke-SystemStateBackup $SystemStateTarget $logs}
        else {
            while ($true) {
                Write-Host "`n[B] Back up configuration (auto-detect local roles)"
                Write-Host '[S] Create a Windows Server system-state backup on another volume'
                Write-Host '[V] Verify a configuration bundle and review capture failures'
                Write-Host '[C] Compare two bundles from this machine (file-level changes)'
                Write-Host '[F] Finish'
                $choice=Read-RecoveryChoice 'Choice' @('B','S','V','C','F')
                if ($choice -eq 'F') {break}
                try {
                    switch ($choice) {
                        B {$result=New-BackupBundle $BackupRoot $Components;if ($result.Status -ne 'Complete') {$exitCode=1}}
                        S {$target=(Read-Host 'Dedicated backup volume, e.g. E: (blank cancels)').Trim();if ($target) {Invoke-SystemStateBackup $target $logs}}
                        V {$path=(Read-Host 'Bundle directory (blank cancels)').Trim().Trim('"');if ($path) {$hash=(Read-Host 'Independently retained manifest SHA-256 (blank = integrity only)').Trim();if (-not (Show-BackupVerification $path $hash)) {$exitCode=1}}}
                        C {$before=(Read-Host 'Earlier bundle directory (blank cancels)').Trim().Trim('"');if ($before) {$after=(Read-Host 'Later bundle directory').Trim().Trim('"');Compare-BackupBundles $before $after | Format-Table -AutoSize | Out-Host}}
                    }
                } catch {$exitCode=1;Write-RecoveryLog $_.Exception.Message ERROR}
            }
        }
    }
} catch {$exitCode=1;Write-RecoveryLog $_.Exception.Message ERROR}
finally {if ($transcriptStarted) {Stop-Transcript | Out-Null}}
exit $exitCode
