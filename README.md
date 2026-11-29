# Endpoint Security Check for Windows

*Free tool by ECIT IT Services. Not affiliated with or endorsed by Microsoft.*

A read-only security check of one Windows PC or server. You get a score out of 100, plain-language
findings with fixes, and a PDF report you can hand to management. By
[ECIT IT Services](https://ecit.co.il).

![Endpoint Security Check for Windows](assets/endpoint-check.png)

## Download

| Platform | Download | Requirements |
|---|---|---|
| Windows | [Endpoint-Security-Check-for-Windows-0.1.0-setup.exe](https://github.com/eyal2005ai-rgb/ecit-endpoint-security-check/releases/download/v0.1.0/Endpoint-Security-Check-for-Windows-0.1.0-setup.exe) | Windows 10/11 or Windows Server 2016+, 64-bit. No admin rights needed to install |

All versions: see [Releases](https://github.com/eyal2005ai-rgb/ecit-endpoint-security-check/releases). Product page: [ecit.co.il](https://ecit.co.il). SHA-256 checksums are attached to each release (`SHA256SUMS.txt`).

## What it checks

| Area | Checks |
|---|---|
| Windows and updates | Windows version still supported (Windows 10 end of support, Windows 11 version end dates, Windows Server), last update installed, restart pending, optional Windows Update search for missing updates |
| Malware protection | Antivirus on (Microsoft Defender or another product), definitions age, Tamper Protection, firewall on for every network profile |
| Encryption and boot | BitLocker / Device encryption on the system drive, Secure Boot, TPM, LSA protection / Credential Guard |
| Accounts and sign-in | Number of local administrators (and whether the signed-in user is one), built-in Administrator and Guest disabled, accounts without a password, LAPS, local password and lockout policy, UAC, automatic screen lock |
| Network exposure | SMBv1, Remote Desktop and Network Level Authentication, SMB signing, risky listening services (Telnet, FTP, VNC…), AutoRun, PowerShell 2.0 |
| Management | Joined to Entra ID / Active Directory |

**Score:** each check has a weight (critical 3, important 2, normal 1). A pass counts fully, a
warning half, a fail nothing; "Info" and "Not checked" items don't count. If any critical check
fails (for example an unsupported Windows version, no antivirus, no disk encryption or SMBv1
on), the score is capped at 60 ("At risk"). 85+ is "Good", 65–84 "Needs attention".

## How to use it

1. Install and open the app. Accept the license on first launch.
2. For complete results, click **Restart as administrator** (some checks, such as TPM and the full
   BitLocker status, need it).
3. Click **Run check** (about 20 seconds; tick the Windows Update search for a deeper check,
   1–3 minutes).
4. The PDF and a JSON copy are saved in `Documents\ECIT Endpoint Reports`.

## Read-only and private

The app reads settings with built-in Windows tools (a PowerShell script you can read in
[resources/collect.ps1](resources/collect.ps1)). It changes nothing on the computer, sends nothing
to ECIT, and has no telemetry. Reports are saved only on your computer.

## First launch on Windows (unsigned app)

The installer isn't code-signed, so Microsoft Defender SmartScreen may say *"Windows protected your
PC"*. Click **More info**, then **Run anyway**. Check the SHA-256 checksum first.

## Build from source

```
packaging\build_windows.bat
```

Or push a tag `v*` and GitHub Actions builds the installer, runs the tests and a real read-only
check on the build machine, and publishes the release (`.github/workflows/release.yml`).

## License

Free to use under the [ECIT End User License Agreement](resources/EULA.txt) (Israeli law).
Open-source components: [THIRD_PARTY_NOTICES.txt](resources/THIRD_PARTY_NOTICES.txt).
Questions or professional services: info@ecit.co.il
