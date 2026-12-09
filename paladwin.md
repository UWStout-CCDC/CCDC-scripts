  drafting ideas for paladwin (windows paladin) here :3
 
  PowerShell TUI that supports everything my current scripts support, 
  as well as management via said TUI, constant reports/statistics, 
  network connections, everything you could ever need for windows security
 
  implement necessary backup solutions, for DNS and WinRM
 
  check claude chat named Help
  WinRM configuration via TUI PLEAAASE I HATE DOING CLI
 
  ==============================================================================
  DRAFTED INVENTORY OF EXISTING SHED SCRIPTS (for paladwin.ps1 TUI planning)
  ==============================================================================
 
  1. shed-dns.ps1 (AD-DNS Server Health Audit, Zone/Record Repair & Recovery)
     - Preconditions & Logging: Requires elevated DC (ProductType = 2), PS 5.1+.
       Logs/transcripts go to C:\Tools\logs\dns-<run>; snapshots + SHA-256
       manifests go to C:\Tools\backups\dns-<run>.
     - Interactive Config: Reads local AD context via localhost ADWS (domain,
       forest, DC hostname, site controllers). Prompts for AD DNS domain,
       internal IPv4 CIDR (/8, /16, /24), and an editable host table (defaults:
       ecomm=.10, mail=.15, splunk=.20, ad-dns=.100, mssql=.120, vyos=.254).
       Automatically maintains canonical DC PTR targets.
     - Snapshots: Captures DNS, NTDS, Netlogon, Kdc, Dnscache, and ADWS service
       states, zones, resource records, server settings/listeners, forwarders,
       local IPv4 addresses, and client DNS resolvers (CLIXML + verified JSON).
     - Read-Only Audit & Sabotage Triage:
       * Checks essential services, local server IP, AD-integrated secure zone
         flags, SOA masters, listening IPs, and adapter DNS client settings.
       * Probes every managed A/PTR record plus _ldap._tcp.dc._msdcs and
         _kerberos._tcp.dc._msdcs SRV records over Default & TCP (Resolve-DnsName).
       * Collects recursion, root hints, scavenging, zone aging, conditional
         forwarders, and flags loopback A/AAAA poisoning for review.
       * Audits unrelated records in domain, reverse, and _msdcs zones against
         an AD/DNS allowlist + operator exceptions; exports CSV/CLIXML plans.
     - Action Menu ([A] Audit again, [R] Repair, [B] Rebuild, [D] dcdiag, [Q] Quit):
       * [D] Runs dcdiag.exe /test:DNS /DnsBasic /v and saves log.
       * [R]/[B] Requires two typed confirmations (START DNS SERVICES, then
         REPAIR/REBUILD DNS ...) and verifies pre-change snapshot hash:
         - Installs DNS role if missing (typed INSTALL DNS) and sets DNS,
           Netlogon, Kdc, Dnscache, ADWS to Automatic & Running.
         - Optionally sets adapter DNS to self, adds server IP to DNS listener,
           and replaces upstream forwarders.
         - Creates/unpauses secure AD-integrated domain, reverse, & _msdcs zones.
         - Adds, repairs, or rebuilds managed A/PTR records (with rollback on
           failure), ensures apex NS and valid AD SOA master, optionally deletes
           audited unrelated records, ensures _msdcs delegation, and runs
           Register-DnsClient + nltest.exe /dsregdns.
 
  2. shed-hardening.ps1 (AD-DNS / MSSQL Server Hardening & Account/Firewall Audit)
     - Preconditions & Role Detection: Requires elevation, no CLI args. Auto-
       detects AD-DNS (DC + AD CS web enrollment) vs. MSSQL (SQL engines, TCP
       ports, SQL Browser UDP 1434). Sets black console theme, creates private
       ACL dirs in C:\Tools\logs & C:\Tools\backups, and starts transcript.
     - Mode Selection (AD-DNS): [H] Full hardening or [K] Kerberos follow-up only.
     - Pre-Change Backup: Exports firewall (.wfw) and captures before/after local
       and ActiveStore effective firewall inventories (CSV/XML).
     - Step 1 (Admin Password + DSRM): Resets built-in RID -500 Administrator
       password (AD via localhost or local user) and syncs DSRM via ntdsutil.
     - Step 2 & 7 (krbtgt Rotation, AD-DNS): Checks key version, last reset,
       ticket lifetimes/clock skew (secedit), and multi-DC replication; offers
       [S] Status, [R] Reset after recommended wait, or [E] Early reset with
       typed confirmation and 64-byte CSPRNG password. Reminds on 2nd reset.
     - Step 3 (Services): Prompts to disable 10 unneeded base services (Spooler,
       RemoteRegistry, DiagTrack, PeerDistSvc, SharedAccess, lltdsvc, SSDPSRV,
       upnphost, WbioSrvc, SNMPTRAP); checks profile-essential services and
       offers [C] Check only or [R] Set required to Automatic & start.
     - Step 4 (Remote Access Cleanup): Kills processes and disables services for
       sshd, ssh-agent, Telnet, AnyDesk, TeamViewer, VNC, and RustDesk; adds
       inbound block rules for TCP 22 & 23.
     - Step 5 (Remote Management Policy):
       * AD-DNS: Disables RDP (fDenyTSConnections=1, TermService Disabled, rules
         disabled) and enables/hardens WinRM (Enable-PSRemoting, Automatic,
         AllowUnencrypted=false, Basic=false, CbtHardeningLevel=Strict).
       * MSSQL: Enables/hardens RDP (NLA, TLS SecurityLayer=2, MinEncryption=3,
         15-min idle timeout) and disables WinRM.
     - Step 6 (Firewall Policy): Prompts for internal CIDR (/8, /16, /24); sets
       Domain/Public/Private to Block Inbound / Allow Outbound with blocked-log
       enabled (pfirewall.log). Applies CCDC-Shed-Hardening scoped rules (public
       scored ports vs. internal-only management, plus inbound blocks for ADWS
       9389, DHCP 67/68/546/547, and external TCP/UDP). Audits/optionally disables
       or removes old local Allow rules, then checks ActiveStore for scored
       block conflicts, missing port blocks, and remaining GPO/scope conflicts.
     - Step 8 (Accounts & Groups): Inventories AD/local accounts and groups;
       supports scoring-name format matching (jsmith, smithj, john.smith, etc.
       with exclusions), wildcards, exact scoring names, and service accounts.
       Offers [P] Preview, [A] Audit, [D] Disable, [R] Remove. Cleans non-
       protected group memberships and resets AD primary groups to Domain Users
       before optional account disablement/removal.
     - Step 9 (Network & Hosts): Displays Get-NetIPConfiguration (IPv4, gateway,
       DNS servers) and lists non-comment entries in etc\hosts for review.
     - Step 10 (Security Baselines): Enables/verifies Defender real-time + PUA
       blocking; inventories/optionally removes Defender exclusions; applies
       lockout policy (10 bad attempts, 15m duration/window); enables & verifies
       SMB Server and Client signing (with registry fallback).
     - Step 11 (Bootstrap Fetch): Downloads shed-installs.ps1 to C:\Tools if missing.
 
  3. shed-installs.ps1 (Tool Downloader, WinGet Bootstrap & Package Installer)
     - Preconditions & Setup: Requires elevation; supports -Branch (shed-branch
       vs. master). Sets black console theme, validates/creates ACL-protected
       C:\Tools, logs, and downloads dirs (rejects untrusted existing portable
       WinGet trees), starts transcript, and detects DC / MSSQL roles.
     - Step 0 (Fetch Scripts): Downloads missing shed-hardening.ps1,
       shed-scraper.ps1, shed-dns.ps1, and shed-recovery.ps1 via BITS. Prompts
       on MSSQL (non-DC) hosts whether to queue Docker CE (install-docker-ce.ps1).
     - WinGet Bootstrap: Finds Microsoft-signed winget.exe in trusted paths;
       on Server 2025+ (build >= 26100) uses Microsoft.WinGet.Client repair; on
       Server 2022/older downloads pinned portable WinGet v1.12.460 (msixbundle +
       dependencies + VC++ x64 redistributable) with SHA-256 verification.
     - Step 1 (Standalone Tools): Foreground BITS downloads + handling for
       SysinternalsSuite.zip (extracted to C:\Tools\Sysinternals + HKCU/HKLM EULA
       accepted), interactive Npcap 1.90 (/winpcap_mode=yes), and optional Docker.
     - Step 2 (Packages & Fallbacks): Installs Mozilla.Firefox, 7zip.7zip,
       BiniSoft.WindowsFirewallControl (-install/-update -close wrapper), and
       interactive Malwarebytes.Malwarebytes via winget; uses direct BITS +
       silent MSI/EXE fallbacks for Firefox, 7-Zip, and WFC if winget fails.
     - Step 3 (Summary & PATH): Prints installation table and adds trusted
       C:\Tools, Sysinternals, and portable WinGet dirs to Machine/session PATH.
 
  4. shed-recovery.ps1 (Manual AD/DNS/GPO/Host Backup, System State & Integrity)
     - CLI & Modes: Supports -Action (Menu, Backup, Verify, Compare, SystemState),
       -Components (Auto, AD, DNS, GPO, Host), -BackupRoot, -BundlePath,
       -CompareWith, -TrustedManifestSha256, -SystemStateTarget. Verify/Compare
       work non-elevated/cross-platform; backups require 64-bit elevated Windows.
     - [B] Configuration Backup Bundle: Auto-detects Host (+ AD/GPO on DC, + DNS
       if DNS service exists). Writes private timestamped bundle with RESTORE.txt,
       progress.json, manifest.json (SchemaVersion 2), and manifest.sha256:
       * AD: Exports domain, forest, users (metadata only, no passwords/secrets),
         groups, computers, OUs, containers/sites policy links, domain + fine-
         grained password policies, Recycle Bin state, counts.json (CLIXML + CSV).
       * DNS: Exports zones, server settings, forwarders, root hints, zone-index,
         per-zone config/records (CLIXML + CSV), and Export-DnsServerZone .dns.
       * GPO: Runs Get-GPO, Backup-GPO -All (Restore-GPO compatible), & XML report.
       * Host: Exports services, IP addresses, DNS client servers, firewall.wfw
         (netsh advfirewall export), and trusted hosts file copy.
     - [S] System-State Backup: Requires Windows Server, Windows-Server-Backup
       feature, non-OS volume (e.g. E:), and typed confirmation; runs wbadmin
       start systemstatebackup and saves job + catalog version logs.
     - [V] Verify Bundle: Rejects reparse points/path traversal/unlisted files,
       verifies all file sizes + SHA-256 hashes against manifest.json, and
       checks optional TrustedManifestSha256 provenance.
     - [C] Compare Bundles: Verifies two bundles from the same MachineGuid and
       reports Added, Removed, Changed, and Unchanged files by SHA-256.
 
  5. shed-scraper.ps1 (Read-Only Persistence/Artifact Inventory & Guarded Review)
     - Preconditions & Workspace: Requires elevation, no CLI args. Collection is
       read-only on audited targets; creates private ACL dirs for logs/reports
       (C:\Tools\logs\scraper-<run>) and quarantine (C:\Tools\Quarantine\scraper-
       <run>), recording findings.csv/.xml, audit.log, actions.jsonl, task XMLs.
     - Stage 1 (Processes & Services): Queries Win32_Process & Win32_Service,
       logs ServiceConfiguration findings, and records binary/command references.
     - Stage 2 (History & Provenance): Scans all user PSReadLine histories for
       suspicious/admin download & tunneling keywords; checks Downloads for
       Zone.Identifier ADS; reads IE/Explorer TypedURLs & TypedPaths.
     - Stage 3 (Startup Points): Inventories Run/RunOnce (HKCU/HKLM/WOW6432Node/
       Policies/Terminal Server), Winlogon Shell/Userinit, and Common/user
       Startup folders (resolving .lnk targets via WScript.Shell).
     - Stage 4 (Scheduled Tasks): Inventories all scheduled tasks (flags non-
       \Microsoft\ or suspicious commands as REVIEW) and snapshots XML backups.
     - Stage 5 (WMI Subscriptions): Report-only inventory of root\subscription
       consumers, filters, and filter-to-consumer bindings.
     - Stage 5b/5c (Launch Hijacks, Policy Sabotage & Role Review):
       * Inventories IFEO (tagging Debugger values), SilentProcessExit, Active
         Setup, Safer/SrpV2 (SRP/AppLocker), AppInit_DLLs, BootExecute,
         AppCertDlls, LSA packages/RunAsPPL, WDigest, SpecialAccounts, W32Time,
         NTDS\Parameters, RDP-Tcp, CMD AutoRun, and PowerShell logging policies.
       * Checks System32 accessibility binaries (sethc, utilman, osk, Magnify,
         Narrator) by Authenticode signature + embedded OriginalFilename.
       * Reads *profile.ps1 scripts, bitsadmin /list /allusers /verbose, key
         Event Log sizes/states, and auditpol /get /category:*.
       * On DCs: reads AD domain & AdminSDHolder ACLs + SYSVOL/NETLOGON ACLs.
       * On SQL hosts: reads SQL registry keys and prompts (default N) for
         read-only SELECT queries (databases, roles, xp_cmdshell/CLR, triggers,
         SQL Agent jobs).
     - Stage 6 (Filesystem Walk): Prompts scope ([H] User/Temp, [F] System drive,
       [C] Custom, [S] Skip; prunes C:\Tools, WinSxS, servicing, Installer),
       computes SHA-256 + Authenticode signature/signer on executable/script types.
     - Optional Review Menu ([L] List, [Q] Quarantine file, [T] Disable task,
       [D] Remove IFEO Debugger, [F] Finish): Enforces dependency completeness,
       protected paths/extensions/signed-file guardrails, verified backup copies,
       and exact typed confirmations (QUARANTINE <ID>, DISABLE <ID>, REMOVE
       DEBUGGER <ID>).