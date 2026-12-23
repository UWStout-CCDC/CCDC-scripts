#Requires -Version 5.1

Set-StrictMode -Version Latest

function New-MonitorRow {
    param(
        [string]$Key,
        [string]$Section,
        [string]$Status = 'WAIT',
        [string]$Name,
        [string]$Summary = '',
        [string]$Details = '',
        [string]$Fingerprint = '',
        [string]$Time = ''
    )
    [PSCustomObject]@{
        Key         = $Key
        Section     = $Section
        Status      = $Status
        Name        = (ConvertTo-PaladwinSafeText $Name -SingleLine)
        Summary     = (ConvertTo-PaladwinSafeText $Summary -SingleLine)
        Details     = (ConvertTo-PaladwinSafeText $Details)
        Fingerprint = $Fingerprint
        Time        = $Time
    }
}

function Add-MonitorActivity {
    param(
        [Parameter(Mandatory = $true)]$State,
        [string]$Severity = 'INFO',
        [string]$Category,
        [string]$Summary,
        [string]$Details = ''
    )
    $entry = [PSCustomObject]@{
        Time     = [DateTimeOffset]::Now.ToString('HH:mm:ss')
        Severity = $Severity
        Category = $Category
        Summary  = (ConvertTo-PaladwinSafeText $Summary -SingleLine)
        Details  = (ConvertTo-PaladwinSafeText $Details)
    }
    $State.Activity.Insert(0, $entry)
    while ($State.Activity.Count -gt 200) {
        $State.Activity.RemoveAt($State.Activity.Count - 1)
    }
    return $entry
}

# Tuned for 4 GB RAM competition VMs:
# - Bounded RunspacePool(1, 2) reuses runspaces instead of spawning extra PowerShell processes/threads.
# - Moderate intervals keep CPU/memory low while tracking network, connections, services, tasks, events, and firewall drift.
# - Heavy DNS zone record enumeration is on-demand only (excluded from background polling).
function New-MonitorState {
    param(
        [ValidateSet('AD-DNS')][string]$Profile = 'AD-DNS', # 'MSSQL' disabled while AD-DNS exclusive
        [string]$Domain = '',
        [string]$DnsServer = '127.0.0.1',
        [string]$WebTarget = '',
        [ValidateRange(1, 2)][int]$MaxWorkers = 2
    )
    $collectors = @(
        @{ Name = 'Services';      IntervalSeconds = 5;  StaleSeconds = 20;  TimeoutSeconds = 10 },
        @{ Name = 'Network';       IntervalSeconds = 15; StaleSeconds = 60;  TimeoutSeconds = 12 },
        @{ Name = 'Connections';   IntervalSeconds = 15; StaleSeconds = 60;  TimeoutSeconds = 12 },
        @{ Name = 'Events';        IntervalSeconds = 15; StaleSeconds = 60;  TimeoutSeconds = 15 },
        @{ Name = 'Tasks';         IntervalSeconds = 30; StaleSeconds = 120; TimeoutSeconds = 15 },
        @{ Name = 'Dns';           IntervalSeconds = 15; StaleSeconds = 45;  TimeoutSeconds = 10 },
        @{ Name = 'Connectivity';  IntervalSeconds = 45; StaleSeconds = 150; TimeoutSeconds = 15 },
        @{ Name = 'FirewallDrift'; IntervalSeconds = 60; StaleSeconds = 180; TimeoutSeconds = 15 }
    )
    $jobs = foreach ($spec in $collectors) {
        [PSCustomObject]@{
            Name            = $spec.Name
            IntervalSeconds = $spec.IntervalSeconds
            StaleSeconds    = $spec.StaleSeconds
            TimeoutSeconds  = $spec.TimeoutSeconds
            NextDue         = [DateTimeOffset]::MinValue
            LastAttempt     = $null
            LastSuccess     = $null
            StartedAt       = $null
            Error           = $null
            BaselineSet     = $false
            Rows            = @()
            Cursors         = @{}
            PowerShell      = $null
            AsyncResult     = $null
        }
    }

    $pool = [RunspaceFactory]::CreateRunspacePool(1, $MaxWorkers)
    $pool.Open()

    [PSCustomObject]@{
        Profile      = $Profile
        Domain       = $Domain
        DnsServer    = $DnsServer
        WebTarget    = $WebTarget
        StartedAt    = [DateTimeOffset]::UtcNow
        MaxWorkers   = $MaxWorkers
        RunspacePool = $pool
        Jobs         = @($jobs)
        Activity     = [Collections.Generic.List[object]]::new()
        Events       = [Collections.Generic.List[object]]::new()
        SeenEvents   = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    }
}

function Set-MonitorJobResult {
    param(
        [Parameter(Mandatory = $true)]$State,
        [Parameter(Mandatory = $true)]$Job,
        [Parameter(Mandatory = $true)]$Result
    )
    if (-not $Result.Success) {
        throw "Rejected unsuccessful monitor result for $($Job.Name): $($Result.Error)"
    }
    $now = [DateTimeOffset]::UtcNow
    $hadError = [bool]$Job.Error
    $Job.LastSuccess = $now
    $Job.Error = $null
    if ($Result.Cursors) { $Job.Cursors = $Result.Cursors }

    if ($Job.Name -eq 'Events') {
        foreach ($ev in @($Result.Rows)) {
            if ($State.SeenEvents.Add($ev.Key)) {
                $State.Events.Add($ev)
            }
        }
        $ordered = @($State.Events | Sort-Object Time -Descending)
        $State.Events.Clear()
        foreach ($ev in @($ordered | Select-Object -First 300)) { $State.Events.Add($ev) }
        if ($hadError) { Add-MonitorActivity $State 'INFO' $Job.Name 'Collector recovered' | Out-Null }
        $Job.Rows = @()
        return
    }

    $incoming = @($Result.Rows)
    if (-not $Job.BaselineSet) {
        $Job.BaselineSet = $true
        $Job.Rows = $incoming
        return
    }

    $oldMap = @{}
    foreach ($r in @($Job.Rows)) { $oldMap[$r.Key] = $r }
    $newMap = @{}
    foreach ($r in $incoming) { $newMap[$r.Key] = $r }

    foreach ($r in $incoming) {
        if (-not $oldMap.ContainsKey($r.Key)) {
            Add-MonitorActivity $State 'WARN' $Job.Name "Appeared: $($r.Name) ($($r.Status))" $r.Summary | Out-Null
        } elseif ($oldMap[$r.Key].Fingerprint -cne $r.Fingerprint -or $oldMap[$r.Key].Status -cne $r.Status) {
            $sev = if ($r.Status -in @('FAIL', 'WARN')) { $r.Status } else { 'INFO' }
            Add-MonitorActivity $State $sev $Job.Name "Changed: $($r.Name) -> $($r.Status)" "$($oldMap[$r.Key].Summary) => $($r.Summary)" | Out-Null
        }
    }
    foreach ($r in @($Job.Rows)) {
        if (-not $newMap.ContainsKey($r.Key)) {
            Add-MonitorActivity $State 'WARN' $Job.Name "Disappeared: $($r.Name)" $r.Summary | Out-Null
        }
    }

    if ($hadError) {
        Add-MonitorActivity $State 'INFO' $Job.Name 'Collector recovered' | Out-Null
    }
    $Job.Rows = $incoming
}

function Set-MonitorJobFailure {
    param(
        [Parameter(Mandatory = $true)]$State,
        [Parameter(Mandatory = $true)]$Job,
        [Parameter(Mandatory = $true)][string]$ErrorMessage
    )
    $clean = ConvertTo-PaladwinSafeText $ErrorMessage -SingleLine
    if ($Job.Error -cne $clean) {
        Add-MonitorActivity $State 'WARN' $Job.Name "Collector failed: $clean" | Out-Null
    }
    $Job.Error = $clean
}

function Stop-MonitorWorker {
    param($Job)
    if ($Job.PowerShell) {
        try { $Job.PowerShell.Stop() } catch {}
        try { $Job.PowerShell.Dispose() } catch {}
    }
    $Job.PowerShell = $null
    $Job.AsyncResult = $null
    $Job.StartedAt = $null
}

function Invoke-MonitorCollectorDirect {
    param(
        [Parameter(Mandatory = $true)][string]$CollectorName,
        [string]$Profile = 'AD-DNS',
        [string]$Domain = '',
        [string]$DnsServer = '127.0.0.1',
        [string]$WebTarget = '',
        [hashtable]$Cursors = @{}
    )
    $nowStr = [DateTimeOffset]::Now.ToString('HH:mm:ss')
    try {
        switch ($CollectorName) {
            'Network' {
                # Avoid Get-NetIPConfiguration: on Server 2022 it trips Set-StrictMode -Version Latest with missing "ifIndex".
                $adapters = @(Get-NetAdapter -ErrorAction Stop)
                $ipRows = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
                $rtRows = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
                $dnsRows = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
                $rows = foreach ($a in $adapters) {
                    $ifIdx = if ($a.PSObject.Properties['InterfaceIndex']) { [int]$a.InterfaceIndex } else { [int]$a.ifIndex }
                    $ips = @($ipRows | Where-Object { [int]$_.InterfaceIndex -eq $ifIdx } | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', '
                    $gw = @($rtRows | Where-Object { [int]$_.InterfaceIndex -eq $ifIdx -and $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | ForEach-Object { $_.NextHop } | Select-Object -Unique) -join ', '
                    $dns = @($dnsRows | Where-Object { [int]$_.InterfaceIndex -eq $ifIdx -and $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique) -join ', '
                    $status = if ($ips) { 'OK' } else { 'WARN' }
                    $desc = if ($a.PSObject.Properties['InterfaceDescription']) { [string]$a.InterfaceDescription } else { '' }
                    New-MonitorRow "net/$ifIdx" 'Network' $status ([string]$a.Name) "IP: $ips | GW: $gw | DNS: $dns" $desc "$ips|$gw|$dns" $nowStr
                }
                return [PSCustomObject]@{ Success = $true; Rows = @($rows); Cursors = $Cursors; Error = $null }
            }
            'Connections' {
                $procMap = @{}
                foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $procMap[[int]$p.Id] = $p.ProcessName }
                $rows = [Collections.Generic.List[object]]::new()
                foreach ($l in @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Sort-Object LocalPort, LocalAddress)) {
                    $pname = if ($procMap.ContainsKey([int]$l.OwningProcess)) { $procMap[[int]$l.OwningProcess] } else { [string]$l.OwningProcess }
                    $key = "listen/$($l.LocalAddress):$($l.LocalPort)"
                    $rows.Add((New-MonitorRow $key 'Connections' 'INFO' "LISTEN :$($l.LocalPort)" "$($l.LocalAddress):$($l.LocalPort) ($pname)" "PID $($l.OwningProcess)" $pname $nowStr))
                }
                foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object { $_.RemoteAddress -notin @('127.0.0.1', '::1') } | Select-Object -First 40)) {
                    $pname = if ($procMap.ContainsKey([int]$c.OwningProcess)) { $procMap[[int]$c.OwningProcess] } else { [string]$c.OwningProcess }
                    $key = "est/$($c.LocalPort)->$($c.RemoteAddress):$($c.RemotePort)"
                    $rows.Add((New-MonitorRow $key 'Connections' 'INFO' "TCP :$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort)" "$pname (PID $($c.OwningProcess))" '' $pname $nowStr))
                }
                return [PSCustomObject]@{ Success = $true; Rows = $rows.ToArray(); Cursors = $Cursors; Error = $null }
            }
            'Services' {
                # MSSQL targets disabled while Paladwin is AD-DNS exclusive:
                # $targets = if ($Profile -eq 'AD-DNS') { ... } else {
                #     @(
                #         @{ Name = 'MSSQLSERVER'; Expect = 'Running' }, @{ Name = 'LanmanServer'; Expect = 'Running' },
                #         @{ Name = 'TermService'; Expect = 'Running' }, @{ Name = 'W32Time'; Expect = 'Running' },
                #         @{ Name = 'WinRM'; Expect = 'Disabled' }, @{ Name = 'sshd'; Expect = 'Disabled' }
                #     )
                # }
                $targets = @(
                    @{ Name = 'DNS'; Expect = 'Running' }, @{ Name = 'NTDS'; Expect = 'Running' },
                    @{ Name = 'Netlogon'; Expect = 'Running' }, @{ Name = 'Kdc'; Expect = 'Running' },
                    @{ Name = 'ADWS'; Expect = 'Running' }, @{ Name = 'WinRM'; Expect = 'Running' },
                    @{ Name = 'W32Time'; Expect = 'Running' }, @{ Name = 'LanmanServer'; Expect = 'Running' },
                    @{ Name = 'sshd'; Expect = 'Disabled' }, @{ Name = 'TermService'; Expect = 'Disabled' }
                )
                $rows = foreach ($t in $targets) {
                    $s = Get-Service -Name $t.Name -ErrorAction SilentlyContinue
                    if (-not $s) {
                        $st = if ($t.Expect -eq 'Disabled') { 'OK' } else { 'WARN' }
                        New-MonitorRow "svc/$($t.Name)" 'Services' $st $t.Name "Not installed (expected $($t.Expect))" '' 'Missing' $nowStr
                        continue
                    }
                    $ok = if ($t.Expect -eq 'Running') { $s.Status -eq 'Running' } else { $s.Status -eq 'Stopped' -and $s.StartType -eq 'Disabled' }
                    $st = if ($ok) { 'OK' } else { 'FAIL' }
                    New-MonitorRow "svc/$($t.Name)" 'Services' $st $t.Name "$($s.Status) ($($s.StartType))" "Expected: $($t.Expect)" "$($s.Status)|$($s.StartType)" $nowStr
                }
                return [PSCustomObject]@{ Success = $true; Rows = @($rows); Cursors = $Cursors; Error = $null }
            }
            'Connectivity' {
                $rows = [Collections.Generic.List[object]]::new()
                $gws = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_ -and $_.PSObject.Properties['NextHop'] -and $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | ForEach-Object { $_.NextHop } | Select-Object -Unique)
                foreach ($gw in $gws) {
                    $ok = Test-Connection -TargetName $gw -Count 1 -TimeoutSeconds 2 -Quiet -ErrorAction SilentlyContinue
                    $rows.Add((New-MonitorRow "conn/gw/$gw" 'Connectivity' $(if ($ok) { 'OK' } else { 'FAIL' }) "Gateway $gw" $(if ($ok) { 'ICMP reachable' } else { 'ICMP unreachable' }) '' "$ok" $nowStr))
                }
                if ($WebTarget) {
                    try {
                        $resp = Invoke-WebRequest -Uri $WebTarget -Method Head -TimeoutSec 4 -UseBasicParsing -ErrorAction Stop
                        $rows.Add((New-MonitorRow 'conn/web' 'Connectivity' 'OK' "Web $WebTarget" "HTTP $($resp.StatusCode)" '' ([string]$resp.StatusCode) $nowStr))
                    } catch {
                        $rows.Add((New-MonitorRow 'conn/web' 'Connectivity' 'WARN' "Web $WebTarget" $_.Exception.Message '' 'ERR' $nowStr))
                    }
                }
                return [PSCustomObject]@{ Success = $true; Rows = $rows.ToArray(); Cursors = $Cursors; Error = $null }
            }
            'Dns' {
                $rows = [Collections.Generic.List[object]]::new()
                if ($Domain) {
                    foreach ($srv in @("_ldap._tcp.dc._msdcs.$Domain", "_kerberos._tcp.dc._msdcs.$Domain")) {
                        try {
                            $ans = @(Resolve-DnsName -Name $srv -Type SRV -Server $DnsServer -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
                            $vals = @($ans | Where-Object Type -EQ 'SRV' | ForEach-Object { "$($_.NameTarget):$($_.Port)" }) -join ', '
                            $rows.Add((New-MonitorRow "dns/$srv" 'Dns' $(if ($vals) { 'OK' } else { 'FAIL' }) $srv $vals '' $vals $nowStr))
                        } catch {
                            $rows.Add((New-MonitorRow "dns/$srv" 'Dns' 'FAIL' $srv $_.Exception.Message '' 'ERR' $nowStr))
                        }
                    }
                }
                return [PSCustomObject]@{ Success = $true; Rows = $rows.ToArray(); Cursors = $Cursors; Error = $null }
            }
            'Tasks' {
                $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' })
                $rows = foreach ($t in $tasks) {
                    $info = Get-ScheduledTaskInfo -InputObject $t -ErrorAction SilentlyContinue
                    $lastRun = if ($info) { [string]$info.LastRunTime } else { '' }
                    $lastCode = if ($info) { [string]$info.LastTaskResult } else { '' }
                    New-MonitorRow "task/$($t.TaskPath)$($t.TaskName)" 'Tasks' 'INFO' $t.TaskName "State=$($t.State); Last=$lastRun ($lastCode)" "$($t.TaskPath)$($t.TaskName)" "$($t.State)|$lastRun|$lastCode" $nowStr
                }
                return [PSCustomObject]@{ Success = $true; Rows = @($rows); Cursors = $Cursors; Error = $null }
            }
            'FirewallDrift' {
                # Lightweight check (no heavy full-store filter joins on a timer).
                $rows = [Collections.Generic.List[object]]::new()
                foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
                    $ok = ([string]$p.Enabled -eq 'True' -and [string]$p.DefaultInboundAction -eq 'Block')
                    $rows.Add((New-MonitorRow "fwprof/$($p.Name)" 'FirewallDrift' $(if ($ok) { 'OK' } else { 'FAIL' }) "Profile $($p.Name)" "Enabled=$($p.Enabled); In=$($p.DefaultInboundAction)" '' "$($p.Enabled)|$($p.DefaultInboundAction)" $nowStr))
                }
                $adws = @(Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName 'CCDC-Block-ADWS' -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Block' })
                $rows.Add((New-MonitorRow 'fw/adws' 'FirewallDrift' $(if ($adws.Count -ge 1) { 'OK' } else { 'WARN' }) 'CCDC-Block-ADWS' $(if ($adws.Count -ge 1) { 'Active' } else { 'Missing/Disabled' }) '' "$($adws.Count)" $nowStr))
                $hardRules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Group 'CCDC-Shed-Hardening' -ErrorAction SilentlyContinue)
                $rows.Add((New-MonitorRow 'fw/count' 'FirewallDrift' 'INFO' 'CCDC-Shed-Hardening Rules' "$($hardRules.Count) active rules" '' "$($hardRules.Count)" $nowStr))
                return [PSCustomObject]@{ Success = $true; Rows = $rows.ToArray(); Cursors = $Cursors; Error = $null }
            }
            'Events' {
                $newCursors = @{}
                foreach ($k in $Cursors.Keys) { $newCursors[$k] = $Cursors[$k] }
                $rows = [Collections.Generic.List[object]]::new()
                foreach ($spec in @(
                    @{ Log = 'Security'; Ids = @(4625, 4720, 4724, 4728, 4732, 4756, 1102) },
                    @{ Log = 'System'; Ids = @(7034, 7036, 7040, 7045, 104) },
                    @{ Log = 'Microsoft-Windows-TaskScheduler/Operational'; Ids = @(100, 102, 106, 140, 141, 200, 201) }
                )) {
                    try {
                        $filter = @{ LogName = $spec.Log; ID = $spec.Ids; StartTime = (Get-Date).AddMinutes(-15) }
                        $evs = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 20 -ErrorAction Stop)
                        foreach ($ev in $evs) {
                            $recId = [long]$ev.RecordId
                            if ($newCursors.ContainsKey($spec.Log) -and $recId -le [long]$newCursors[$spec.Log]) { continue }
                            $msg = if ($ev.Message) { ($ev.Message -split "`n")[0] } else { '' }
                            $rows.Add((New-MonitorRow "$($spec.Log)/$recId" 'Events' 'INFO' "$($spec.Log) $($ev.Id)" $msg ([string]$ev.Message) ([string]$recId) $ev.TimeCreated.ToUniversalTime().ToString('o')))
                        }
                        if ($evs.Count) {
                            $maxId = ($evs | Measure-Object -Property RecordId -Maximum).Maximum
                            if (-not $newCursors.ContainsKey($spec.Log) -or $maxId -gt $newCursors[$spec.Log]) { $newCursors[$spec.Log] = $maxId }
                        }
                    } catch {}
                }
                return [PSCustomObject]@{ Success = $true; Rows = $rows.ToArray(); Cursors = $newCursors; Error = $null }
            }
        }
    } catch {
        return [PSCustomObject]@{ Success = $false; Rows = @(); Cursors = $Cursors; Error = $_.Exception.Message }
    }
}

function Update-MonitorState {
    param(
        [Parameter(Mandatory = $true)]$State,
        [string]$CoreModulePath = (Join-Path $PSScriptRoot 'Shed.Core.psm1'),
        [string]$MonitorModulePath = (Join-Path $PSScriptRoot 'Shed.Monitor.psm1')
    )
    $now = [DateTimeOffset]::UtcNow

    foreach ($job in $State.Jobs) {
        if (-not $job.PowerShell) { continue }
        if ($job.AsyncResult.IsCompleted) {
            try {
                $output = $job.PowerShell.EndInvoke($job.AsyncResult)
                $result = $output | Select-Object -Last 1
                if ($result) {
                    Set-MonitorJobResult -State $State -Job $job -Result $result
                } else {
                    $errs = @($job.PowerShell.Streams.Error | ForEach-Object { $_.ToString() }) -join '; '
                    Set-MonitorJobFailure -State $State -Job $job $(if ($errs) { $errs } else { 'Collector returned no output.' })
                }
            } catch {
                Set-MonitorJobFailure -State $State -Job $job $_.Exception.Message
            } finally {
                Stop-MonitorWorker $job
                $job.NextDue = $now.AddSeconds($job.IntervalSeconds)
            }
        } elseif (($now - $job.StartedAt).TotalSeconds -ge $job.TimeoutSeconds) {
            Stop-MonitorWorker $job
            Set-MonitorJobFailure -State $State -Job $job "Collector timeout after $($job.TimeoutSeconds)s."
            $job.NextDue = $now.AddSeconds($job.IntervalSeconds)
        }
    }

    $running = @($State.Jobs | Where-Object { $_.PowerShell }).Count
    foreach ($job in @($State.Jobs | Where-Object { -not $_.PowerShell -and $_.NextDue -le $now } | Sort-Object NextDue)) {
        if ($running -ge $State.MaxWorkers) { break }
        $job.LastAttempt = $now
        $job.StartedAt = $now
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $State.RunspacePool
        $null = $ps.AddScript({
            param($CorePath, $MonPath, $Name, $Profile, $Domain, $DnsServer, $WebTarget, $Cursors)
            if (-not (Get-Command Invoke-MonitorCollectorDirect -ErrorAction SilentlyContinue)) {
                Import-Module -Name $CorePath -DisableNameChecking -ErrorAction Stop
                Import-Module -Name $MonPath -DisableNameChecking -ErrorAction Stop
            }
            Invoke-MonitorCollectorDirect -CollectorName $Name -Profile $Profile -Domain $Domain -DnsServer $DnsServer -WebTarget $WebTarget -Cursors $Cursors
        }).AddArgument($CoreModulePath).AddArgument($MonitorModulePath).AddArgument($job.Name).AddArgument($State.Profile).AddArgument($State.Domain).AddArgument($State.DnsServer).AddArgument($State.WebTarget).AddArgument($job.Cursors)
        $job.PowerShell = $ps
        $job.AsyncResult = $ps.BeginInvoke()
        $running++
    }
}

function Get-MonitorRows {
    param(
        [Parameter(Mandatory = $true)]$State,
        [string]$Section = 'All',
        [string]$Search = ''
    )
    $now = [DateTimeOffset]::UtcNow
    $rows = [Collections.Generic.List[object]]::new()

    foreach ($job in $State.Jobs) {
        if ($Section -notin @('All', 'Overview') -and $job.Name -ne $Section) { continue }
        if ($job.Error) {
            $rows.Add((New-MonitorRow "err/$($job.Name)" $job.Name 'UNKNOWN' "$($job.Name) Collector" $job.Error '' $job.Error))
        }
        $stale = $job.LastSuccess -and (($now - $job.LastSuccess).TotalSeconds -gt $job.StaleSeconds -or [bool]$job.Error)
        if (-not $job.LastSuccess -and -not $job.Error -and $job.Name -ne 'Events') {
            $rows.Add((New-MonitorRow "wait/$($job.Name)" $job.Name 'WAIT' "$($job.Name) Collector" 'Waiting for first sample...' '' 'WAIT'))
            continue
        }
        foreach ($r in @($job.Rows)) {
            $rowStatus = if ($stale -and $r.Status -eq 'OK') { 'STALE' } else { $r.Status }
            $rows.Add((New-MonitorRow $r.Key $r.Section $rowStatus $r.Name $r.Summary $r.Details $r.Fingerprint $r.Time))
        }
    }

    if ($Section -in @('All', 'Events')) {
        foreach ($ev in @($State.Events)) { $rows.Add($ev) }
    }

    if ($Search) {
        return @($rows | Where-Object {
            $_.Name.IndexOf($Search, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $_.Summary.IndexOf($Search, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $_.Section.IndexOf($Search, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
            $_.Status.IndexOf($Search, [StringComparison]::OrdinalIgnoreCase) -ge 0
        })
    }
    return $rows.ToArray()
}

function Stop-MonitorState {
    param([Parameter(Mandatory = $true)]$State)
    foreach ($job in $State.Jobs) { Stop-MonitorWorker $job }
    if ($State.RunspacePool) {
        try { $State.RunspacePool.Close() } catch {}
        try { $State.RunspacePool.Dispose() } catch {}
        $State.RunspacePool = $null
    }
}

Export-ModuleMember -Function @(
    'New-MonitorRow',
    'Add-MonitorActivity',
    'New-MonitorState',
    'Set-MonitorJobResult',
    'Set-MonitorJobFailure',
    'Stop-MonitorWorker',
    'Invoke-MonitorCollectorDirect',
    'Update-MonitorState',
    'Get-MonitorRows',
    'Stop-MonitorState'
)
