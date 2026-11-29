# Endpoint Security Check for Windows - data collector (READ-ONLY).
# Reads settings and status only. It changes nothing on this computer.
# Output: one JSON object on stdout. Every probe is wrapped so one failure never stops the rest.
# Free tool by ECIT IT Services - info@ecit.co.il - ecit.co.il
param([switch]$Updates)

try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$r = [ordered]@{}

function Try-Get([scriptblock]$Block) {
    try { & $Block } catch { @{ error = $_.Exception.Message } }
}
function Reg([string]$Path, [string]$Name) {
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

# ---- context
$r.is_admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$r.computer = $env:COMPUTERNAME
$r.user = "$env:USERDOMAIN\$env:USERNAME"

# ---- operating system
$r.os = Try-Get {
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    @{
        caption       = $os.Caption
        version       = $os.Version
        build         = [int]$os.BuildNumber
        ubr           = Reg $cv 'UBR'
        display_ver   = Reg $cv 'DisplayVersion'
        product_type  = [int]$os.ProductType      # 1 workstation, 2 domain controller, 3 server
        last_boot     = $os.LastBootUpTime.ToString('s')
        install_date  = $os.InstallDate.ToString('s')
        architecture  = $os.OSArchitecture
    }
}
$r.computer_system = Try-Get {
    $cs = Get-CimInstance Win32_ComputerSystem
    @{ manufacturer = $cs.Manufacturer; model = $cs.Model; domain = $cs.Domain;
       part_of_domain = [bool]$cs.PartOfDomain }
}
$r.join = Try-Get {
    $out = & dsregcmd.exe /status 2>$null
    $get = { param($k) $line = $out | Where-Object { $_ -match "^\s*$k\s*:" } | Select-Object -First 1
             if ($line) { ($line -split ':', 2)[1].Trim() } else { $null } }
    @{ azure_ad_joined = (& $get 'AzureAdJoined'); domain_joined = (& $get 'DomainJoined');
       enterprise_joined = (& $get 'EnterpriseJoined'); tenant_name = (& $get 'TenantName') }
}

# ---- updates
$r.hotfix = Try-Get {
    $hf = Get-CimInstance Win32_QuickFixEngineering | Where-Object { $_.InstalledOn } |
          Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($hf) { @{ last_id = $hf.HotFixID; last_date = ([datetime]$hf.InstalledOn).ToString('s') } } else { @{} }
}
$r.update_history = Try-Get {
    $s = New-Object -ComObject Microsoft.Update.Session
    $searcher = $s.CreateUpdateSearcher()
    $n = $searcher.GetTotalHistoryCount()
    $last = $null
    if ($n -gt 0) {
        $h = $searcher.QueryHistory(0, [Math]::Min($n, 50)) |
             Where-Object { $_.ResultCode -eq 2 -and $_.Operation -eq 1 } |
             Sort-Object Date -Descending | Select-Object -First 1
        if ($h) { $last = $h.Date.ToString('s') }
    }
    @{ last_success = $last }
}
$r.pending_reboot = Try-Get {
    $p = $false
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $p = $true }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $p = $true }
    @{ pending = $p }
}
if ($Updates) {
    $r.pending_updates = Try-Get {
        $s = New-Object -ComObject Microsoft.Update.Session
        $res = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $list = @()
        foreach ($u in $res.Updates) {
            $list += @{ title = $u.Title; severity = $u.MsrcSeverity; security = [bool]($u.Categories | Where-Object { $_.Name -eq 'Security Updates' }) }
        }
        @{ count = $res.Updates.Count; items = $list }
    }
}

# ---- antivirus
$r.defender = Try-Get {
    $m = Get-MpComputerStatus
    @{
        am_running_mode     = "$($m.AMRunningMode)"
        antivirus_enabled   = [bool]$m.AntivirusEnabled
        realtime            = [bool]$m.RealTimeProtectionEnabled
        tamper              = [bool]$m.IsTamperProtected
        signature_age_days  = [int]$m.AntivirusSignatureAge
        signature_updated   = if ($m.AntivirusSignatureLastUpdated) { $m.AntivirusSignatureLastUpdated.ToString('s') } else { $null }
        quick_scan_age_days = [int]$m.QuickScanAge
    }
}
$r.av_products = Try-Get {
    $list = @()
    foreach ($p in (Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct)) {
        $state = [int]$p.productState
        $list += @{ name = $p.displayName; enabled = ((($state -shr 12) -band 0xF) -in 1, 3);
                    up_to_date = ((($state -shr 4) -band 0xF) -eq 0) }
    }
    @{ items = $list }
}

# ---- firewall
$r.firewall = Try-Get {
    $list = @()
    foreach ($p in (Get-NetFirewallProfile)) {
        $list += @{ name = "$($p.Name)"; enabled = ("$($p.Enabled)" -eq 'True'); inbound = "$($p.DefaultInboundAction)" }
    }
    @{ profiles = $list }
}

# ---- disk encryption
$r.bitlocker = Try-Get {
    $drive = $env:SystemDrive
    $shell = New-Object -ComObject Shell.Application
    $v = $shell.NameSpace("$drive\").Self.ExtendedProperty('System.Volume.BitLockerProtection')
    $out = @{ drive = $drive; protection = $v }
    if ($r.is_admin) {
        try {
            $b = Get-BitLockerVolume -MountPoint $drive
            $out.status = "$($b.ProtectionStatus)"; $out.volume_status = "$($b.VolumeStatus)"
            $out.method = "$($b.EncryptionMethod)"; $out.percent = [int]$b.EncryptionPercentage
        } catch { $out.detail_error = $_.Exception.Message }
    }
    $out
}

# ---- boot and hardware security
$r.secure_boot = Try-Get { @{ enabled = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled' } }
$r.tpm = Try-Get {
    if (-not $r.is_admin) { @{ error = 'needs admin' } }
    else { $t = Get-Tpm; @{ present = [bool]$t.TpmPresent; ready = [bool]$t.TpmReady } }
}
$r.lsa = Try-Get {
    @{ run_as_ppl = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
       cred_guard = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LsaCfgFlags'
       vbs_running = Try-Get { (Get-CimInstance -Namespace root/Microsoft/Windows/DeviceGuard -ClassName Win32_DeviceGuard).SecurityServicesRunning } }
}

# ---- accounts
$r.local_admins = Try-Get {
    $list = @()
    foreach ($m in (Get-LocalGroupMember -SID 'S-1-5-32-544')) {
        $list += @{ name = "$($m.Name)"; source = "$($m.PrincipalSource)"; type = "$($m.ObjectClass)"; sid = "$($m.SID)" }
    }
    @{ members = $list }
}
$r.local_users = Try-Get {
    $list = @()
    foreach ($u in (Get-LocalUser)) {
        $list += @{ name = $u.Name; enabled = [bool]$u.Enabled; sid = "$($u.SID)";
                    password_required = [bool]$u.PasswordRequired;
                    password_expires = [bool]($u.PasswordExpires -ne $null);
                    last_logon = if ($u.LastLogon) { $u.LastLogon.ToString('s') } else { $null } }
    }
    @{ users = $list }
}
$r.password_policy = Try-Get {
    $out = & net.exe accounts 2>$null
    $map = @{}
    foreach ($line in $out) { if ($line -match '^(.+?):\s+(.+)$') { $map[$matches[1].Trim()] = $matches[2].Trim() } }
    @{ raw = $map }
}
$r.laps = Try-Get {
    @{
        windows_laps_policy = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS') -or
                              (Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LAPS')
        windows_laps_backup = Reg 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' 'BackupDirectory'
        windows_laps_backup_gpo = Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LAPS' 'BackupDirectory'
        legacy_laps = Reg 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' 'AdmPwdEnabled'
        legacy_cse = Test-Path 'C:\Program Files\LAPS\CSE\AdmPwd.dll'
    }
}
$r.uac = Try-Get {
    $p = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    @{ enable_lua = Reg $p 'EnableLUA'; consent_admin = Reg $p 'ConsentPromptBehaviorAdmin';
       secure_desktop = Reg $p 'PromptOnSecureDesktop'; inactivity_timeout = Reg $p 'InactivityTimeoutSecs' }
}
$r.screen_lock = Try-Get {
    $d = 'HKCU:\Control Panel\Desktop'
    $pol = 'HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop'
    @{ active = Reg $d 'ScreenSaveActive'; secure = Reg $d 'ScreenSaverIsSecure'; timeout = Reg $d 'ScreenSaveTimeOut'
       pol_active = Reg $pol 'ScreenSaveActive'; pol_secure = Reg $pol 'ScreenSaverIsSecure'; pol_timeout = Reg $pol 'ScreenSaveTimeOut' }
}

# ---- network exposure
$r.smb1 = Try-Get {
    $out = @{ registry = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'SMB1' }
    try { $out.server_enabled = [bool](Get-SmbServerConfiguration).EnableSMB1Protocol } catch { $out.server_error = $_.Exception.Message }
    $svc = Get-Service -Name mrxsmb10 -ErrorAction SilentlyContinue
    $out.client_driver = if ($svc) { "$($svc.StartType)" } else { 'absent' }
    $out
}
$r.smb_signing = Try-Get {
    @{ server_required = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RequireSecuritySignature'
       client_required = Reg 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'RequireSecuritySignature' }
}
$r.rdp = Try-Get {
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    @{ deny = Reg $ts 'fDenyTSConnections'; pol_deny = Reg $pol 'fDenyTSConnections'
       nla = Reg "$ts\WinStations\RDP-Tcp" 'UserAuthentication'; pol_nla = Reg $pol 'UserAuthentication'
       port = Reg "$ts\WinStations\RDP-Tcp" 'PortNumber' }
}
$r.guest = Try-Get {
    $g = Get-LocalUser | Where-Object { "$($_.SID)" -like '*-501' } | Select-Object -First 1
    @{ enabled = if ($g) { [bool]$g.Enabled } else { $false } }
}
$r.autorun = Try-Get {
    @{ hklm = Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
       hkcu = Reg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
       disable_autoplay = Reg 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers' 'DisableAutoplay' }
}
$r.ps2 = Try-Get {
    @{ engine = Reg 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine' 'PowerShellVersion' }
}
$r.listening = Try-Get {
    $list = @()
    foreach ($c in (Get-NetTCPConnection -State Listen | Where-Object { $_.LocalAddress -notin '127.0.0.1', '::1' })) {
        $list += [int]$c.LocalPort
    }
    @{ ports = @($list | Sort-Object -Unique) }
}

$r | ConvertTo-Json -Depth 6 -Compress
