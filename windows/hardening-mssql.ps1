# Import necessary modules
Import-Module -Name Microsoft.PowerShell.LocalAccounts
Import-Module -Name NetSecurity
Import-Module -Name BitsTransfer

$Host.UI.RawUI.ForegroundColor = "Blue"
$Host.UI.RawUI.BackgroundColor = "Black"
Clear-Host
Write-Host "                                                                                                                                            "'
                        ██╗    ██╗██╗███╗   ██╗██████╗  ██████╗ ██╗    ██╗███████╗     ██████╗██╗     ███████╗ █████╗ ███╗   ██╗███████╗██████╗                         
                        ██║    ██║██║████╗  ██║██╔══██╗██╔═══██╗██║    ██║██╔════╝    ██╔════╝██║     ██╔════╝██╔══██╗████╗  ██║██╔════╝██╔══██╗                        
                        ██║ █╗ ██║██║██╔██╗ ██║██║  ██║██║   ██║██║ █╗ ██║███████╗    ██║     ██║     █████╗  ███████║██╔██╗ ██║█████╗  ██████╔╝                        
                        ██║███╗██║██║██║╚██╗██║██║  ██║██║   ██║██║███╗██║╚════██║    ██║     ██║     ██╔══╝  ██╔══██║██║╚██╗██║██╔══╝  ██╔══██╗                        
                        ╚███╔███╔╝██║██║ ╚████║██████╔╝╚██████╔╝╚███╔███╔╝███████║    ╚██████╗███████╗███████╗██║  ██║██║ ╚████║███████╗██║  ██║                        
                         ╚══╝╚══╝ ╚═╝╚═╝  ╚═══╝╚═════╝  ╚═════╝  ╚══╝╚══╝ ╚══════╝     ╚═════╝╚══════╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝                        
                                                                                                                                                                        
███████╗██╗  ██╗██████╗  █████╗ ███╗   ██╗██████╗ ███████╗██████╗      █████╗ ███╗   ██╗██████╗     ███████╗███╗   ██╗██╗  ██╗ █████╗ ███╗   ██╗ ██████╗███████╗██████╗ 
██╔════╝╚██╗██╔╝██╔══██╗██╔══██╗████╗  ██║██╔══██╗██╔════╝██╔══██╗    ██╔══██╗████╗  ██║██╔══██╗    ██╔════╝████╗  ██║██║  ██║██╔══██╗████╗  ██║██╔════╝██╔════╝██╔══██╗
█████╗   ╚███╔╝ ██████╔╝███████║██╔██╗ ██║██║  ██║█████╗  ██║  ██║    ███████║██╔██╗ ██║██║  ██║    █████╗  ██╔██╗ ██║███████║███████║██╔██╗ ██║██║     █████╗  ██║  ██║
██╔══╝   ██╔██╗ ██╔═══╝ ██╔══██║██║╚██╗██║██║  ██║██╔══╝  ██║  ██║    ██╔══██║██║╚██╗██║██║  ██║    ██╔══╝  ██║╚██╗██║██╔══██║██╔══██║██║╚██╗██║██║     ██╔══╝  ██║  ██║
███████╗██╔╝ ██╗██║     ██║  ██║██║ ╚████║██████╔╝███████╗██████╔╝    ██║  ██║██║ ╚████║██████╔╝    ███████╗██║ ╚████║██║  ██║██║  ██║██║ ╚████║╚██████╗███████╗██████╔╝
╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝╚═╝  ╚═══╝╚═════╝ ╚══════╝╚═════╝     ╚═╝  ╚═╝╚═╝  ╚═══╝╚═════╝     ╚══════╝╚═╝  ╚═══╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝╚══════╝╚═════╝ '
                                                                                                                                                                        

# Prompt for new administrator password and confirmation
try {
    do {
        $newAdminPassword = Read-Host -AsSecureString "Enter new password for the local administrator account"
        $confirmAdminPassword = Read-Host -AsSecureString "Confirm new password for the local administrator account"

        $newAdminPasswordPlain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($newAdminPassword))
        $confirmAdminPasswordPlain = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($confirmAdminPassword))

        if ($newAdminPasswordPlain -ne $confirmAdminPasswordPlain) {
            Write-Host "Passwords do not match. Please try again."
        }
    } while ($newAdminPasswordPlain -ne $confirmAdminPasswordPlain)

    # Change local administrator password
    $adminAccount = Get-LocalUser -Name "Administrator"
    Set-LocalUser -Name $adminAccount -Password $newAdminPassword
    Write-Host "--------------------------------------------------------------------------------"
    Write-Host "Administrator password changed."
    Write-Host "--------------------------------------------------------------------------------"
} catch {
    Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
    Write-Host "An error occurred while changing the administrator password: $_"
    Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
}


# Initialize the global jobs array
$global:jobs = @()

function Start-LoggedJob {
    param (
        [string]$JobName,
        [scriptblock]$ScriptBlock
    )
    
    $job = Start-Job -Name $JobName -ScriptBlock $ScriptBlock
    $global:jobs += @($job)  # Ensure the job is added as an array element
    Write-Host "Started job: $JobName"
}

# Disable guest account
Start-LoggedJob -JobName "Disable Guest Account" -ScriptBlock {
    try {
        $guestAccount = Get-LocalUser -Name "Guest"
        if ($guestAccount.Enabled) {
            Disable-LocalUser -Name "Guest"
            Write-Host "--------------------------------------------------------------------------------"
            Write-Host "Guest account has been disabled."
            Write-Host "--------------------------------------------------------------------------------"
        } else {
            Write-Host "--------------------------------------------------------------------------------"
            Write-Host "Guest account is already disabled."
            Write-Host "--------------------------------------------------------------------------------"
        }
    } catch {
        Write-Hos   t "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
        Write-Host "An error occurred while disabling the guest account: $_"
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
    }
}

# Enable Windows Defender with real-time protection and PUA protection
Start-LoggedJob -JobName "Enable Windows Defender" -ScriptBlock {
    try {
        Set-MpPreference -DisableRealtimeMonitoring $false
        Set-MpPreference -PUAProtection Enabled
        
        Write-Host "--------------------------------------------------------------------------------"
        Write-Host "Windows Defender enabled with real-time protection and PUA protection."
        Write-Host "--------------------------------------------------------------------------------"
    } catch {
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
        Write-Host "An error occurred while enabling Windows Defender: $_"
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
    }
}

 Enable Windows Firewall with basic rules
Start-LoggedJob -JobName "Configure Windows Firewall" -ScriptBlock {
    try {
        # Export existing Firewall rules using netsh
        netsh advfirewall export "$ccdcPath\firewall.old"

        # Enable Windows Firewall profiles
        Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True

        # Block by default
        Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultInboundAction Block -DefaultOutboundAction Block
        Set-NetFirewallProfile -Profile Domain,Public,Private -NotifyOnListen True

        # Enable Logging
        Set-NetFirewallProfile -Profile Domain,Public,Private -LogFileName "$ccdcPath\pfirewall.log" -LogMaxSizeKilobytes 8192 -LogAllowed True -LogBlocked True

        # Disable existing on all profiles rules
        Get-NetFirewallRule | Set-NetFirewallRule -Profile Domain -Enabled False
        Get-NetFirewallRule | Set-NetFirewallRule -Profile Private -Enabled False
        Get-NetFirewallRule | Set-NetFirewallRule -Profile Public -Enabled False

        # Inbound rules
        New-NetFirewallRule -DisplayName "Allow Inbound MSSQL (TCP 1433)" -Direction Inbound -Protocol TCP -LocalPort 1433 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Inbound MSSQL Browser (UDP 1434)" -Direction Inbound -Protocol UDP -LocalPort 1434 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Inbound RDP (TCP 3389)" -Direction Inbound -Protocol TCP -LocalPort 3389 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Inbound RDP (UDP 3389)" -Direction Inbound -Protocol UDP -LocalPort 3389 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Inbound ICMPv4 Echo" -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Inbound ICMPv6 Echo" -Direction Inbound -Protocol ICMPv6 -IcmpType 128 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Inbound SMB (TCP 445)" -Direction Inbound -Protocol TCP -LocalPort 445 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Inbound SMB (UDP 139)" -Direction Inbound -Protocol UDP -LocalPort 139 -Action Allow -Profile Any
        
        # Outbound rules
        New-NetFirewallRule -DisplayName "Allow Outbound Web (TCP 80,443)" -Direction Outbound -Protocol TCP -RemotePort 80,443 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Outbound DNS (UDP 53)" -Direction Outbound -Protocol UDP -RemotePort 53 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Outbound DNS (TCP 53)" -Direction Outbound -Protocol TCP -RemotePort 53 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Outbound Kerberos (TCP 88,464)" -Direction Outbound -Protocol TCP -RemotePort 88,464 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Outbound Kerberos (UDP 88,464)" -Direction Outbound -Protocol UDP -RemotePort 88,464 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Outbound LDAP (TCP 389,636,3268,3269)" -Direction Outbound -Protocol TCP -RemotePort 135,139,389,636,3268,3269 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Outbound LDAP (UDP 389)" -Direction Outbound -Protocol UDP -RemotePort 389 -Action Allow -Profile Any
        New-NetFirewallRule -DisplayName "Allow Outbound NTP (UDP 123)" -Direction Outbound -Protocol UDP -RemotePort 123 -Action Allow -Profile Any

        Write-Host "--------------------------------------------------------------------------------"
        Write-Host "Windows Firewall configured with basic rules."
        Write-Host "--------------------------------------------------------------------------------"
    } catch {
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
        Write-Host "An error occurred while configuring Windows Firewall: $_"
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
    }
}

# Set account lockout policies
Start-LoggedJob -JobName "Set Account Lockout Policies" -ScriptBlock { 
    try {
        net accounts /lockoutthreshold:5 /lockoutduration:30 /lockoutwindow:30 
        Write-Host "--------------------------------------------------------------------------------"
        Write-Host "Account lockout policies set."
        Write-Host "--------------------------------------------------------------------------------"
    } catch {
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++" 
        Write-Host "An error occurred while setting account lockout policies: $_"
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++" 
    }
}

#Enable audit policies for key events like login, account management, file system changes, and registry changes
Start-LoggedJob -JobName "Enable Audit Policies" -ScriptBlock {
    try {
        AuditPol.exe /set /category:"System" /subcategory:"Security State Change" /success:enable /failure:enable
        AuditPol.exe /set /category:"System" /subcategory:"System Integrity" /success:enable /failure:enable
        AuditPol.exe /set /category:"System" /subcategory:"Other System Events" /success:enable /failure:enable
        AuditPol.exe /set /category:"Logon/Logoff" /subcategory:"Logon" /success:enable /failure:enable
        AuditPol.exe /set /category:"Logon/Logoff" /subcategory:"Account Lockout" /success:enable /failure:enable
        AuditPol.exe /set /category:"Logon/Logoff" /subcategory:"Special Logon" /success:enable /failure:enable
        AuditPol.exe /set /category:"Logon/Logoff" /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable
        AuditPol.exe /set /category:"Logon/Logoff" /subcategory:"Group Membership" /success:enable /failure:enable
        AuditPol.exe /set /category:"Logon/Logoff" /subcategory:"Access Rights" /success:enable /failure:enable
        AuditPol.exe /set /category:"Object Access" /subcategory:"File System" /success:enable /failure:enable
        AuditPol.exe /set /category:"Object Access" /subcategory:"Registry" /success:enable /failure:enable
        AuditPol.exe /set /category:"Object Access" /subcategory:"SAM" /success:enable /failure:enable
        AuditPol.exe /set /category:"Object Access" /subcategory:"File Share" /success:enable /failure:enable
        AuditPol.exe /set /category:"Detailed Tracking" /subcategory:"Process Creation" /success:enable /failure:enable
        AuditPol.exe /set /category:"Detailed Tracking" /subcategory:"Process Termination" /success:enable /failure:enable
        AuditPol.exe /set /category:"Policy Change" /subcategory:"Audit Policy Change" /success:enable /failure:enable
        AuditPol.exe /set /category:"Policy Change" /subcategory:"Authentication Policy Change" /success:enable /failure:enable
        AuditPol.exe /set /category:"Policy Change" /subcategory:"Authorization Policy Change" /success:enable /failure:enable
        AuditPol.exe /set /category:"Policy Change" /subcategory:"Filtering Platform Policy Change" /success:enable /failure:enable
        AuditPol.exe /set /category:"Account Management" /subcategory:"User Account Management" /success:enable /failure:enable
        AuditPol.exe /set /category:"Account Management" /subcategory:"Other Account Management Events" /success:enable /failure:enable
        AuditPol.exe /set /category:"DS Access" /subcategory:"Directory Service Access" /success:enable /failure:enable
        AuditPol.exe /set /category:"DS Access" /subcategory:"Directory Service Changes" /success:enable /failure:enable
        AuditPol.exe /set /category:"Account Logon" /subcategory:"Credential Validation" /success:enable /failure:enable
        AuditPol.exe /set /category:"Account Logon" /subcategory:"Kerberos Authentication" /success:enable /failure:enable
        Write-Host "--------------------------------------------------------------------------------"
        Write-Host "Audit policies for login, account management, file system changes, and registry changes enabled."
        Write-Host "--------------------------------------------------------------------------------"
    } catch {
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
        Write-Host "An error occurred while enabling audit policies: $_"
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
    }
}

# Disable powershell remoting
Start-LoggedJob -JobName "Disable PowerShell Remoting" -ScriptBlock {
    try {
        # Disable PSRemoting
        Disable-PSRemoting -Force

        # Delete the listener that accepts requests on any IP address
        winrm delete winrm/config/Listener?Address=*+Transport=HTTP
        winrm delete winrm/config/Listener?Address=*+Transport=HTTPS

        # Stop and disable the WinRM service
        Stop-Service -Name WinRM -Force
        Set-Service -Name WinRM -StartupType Disabled
        # Restore the value of the LocalAccountTokenFilterPolicy to 0
        $regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
        Set-ItemProperty -Path $regPath -Name "LocalAccountTokenFilterPolicy" -Value 0

        Write-Host "--------------------------------------------------------------------------------"
        Write-Host "PowerShell remoting disabled."
        Write-Host "--------------------------------------------------------------------------------"
    } catch {
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
        Write-Host "An error occurred while disabling PowerShell remoting: $_"
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
    }
}


## Make sure the only SMB allowed is SMBv2 (we hate SMBv1)
Start-LoggedJob -JobName "Force the Good SMB" -ScriptBlock {
    try {
        Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
        Set-SmbServerConfiguration -EnableSMB2Protocol $true -Force
        
        Write-Host "--------------------------------------------------------------------------------"
        Write-Host "SMB upgraded."
        Write-Host "--------------------------------------------------------------------------------"
    } catch {
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
        Write-Host "An error occurred while upgrading SMB: $_"
        Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
    }
}

# Monitor jobs
while ($jobs.Count -gt 0) {
    foreach ($job in $jobs) {
        if ($job.State -eq 'Completed') {
            $job | Receive-Job
            $jobs = $jobs | Where-Object { $_.Id -ne $job.Id }
        }
    }
    Start-Sleep -Seconds 5
}

# Install winget
try {
    Write-Host "Installing winget..."
    Install-Script -Name winget-install
    winget-install
    Write-Host "--------------------------------------------------------------------------------"
    Write-Host "Winget installation complete."
    Write-Host "--------------------------------------------------------------------------------"
} catch {
    Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
    Write-Host "An error occurred while installing winget: $_"
    Write-Host "+++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++"
}