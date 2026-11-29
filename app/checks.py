"""Turns the collector's raw facts into scored, plain-language findings.

Pure functions only (no Windows calls), so every rule is unit-tested on any OS.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime
from enum import Enum


class Status(str, Enum):
    PASS = "Pass"
    WARN = "Warning"
    FAIL = "Fail"
    INFO = "Info"
    UNKNOWN = "Not checked"


SCORE_FACTOR = {Status.PASS: 1.0, Status.WARN: 0.5, Status.FAIL: 0.0}


@dataclass
class Finding:
    id: str
    category: str
    title: str
    status: Status
    detail: str
    fix: str = ""
    weight: int = 1
    why: str = ""
    items: list[str] = field(default_factory=list)


CAT_OS = "Windows and updates"
CAT_AV = "Malware protection"
CAT_DISK = "Encryption and boot"
CAT_ACC = "Accounts and sign-in"
CAT_NET = "Network exposure"
CAT_MGMT = "Management"
CATEGORIES = [CAT_OS, CAT_AV, CAT_DISK, CAT_ACC, CAT_NET, CAT_MGMT]

# ---------------------------------------------------------------------------
# Windows lifecycle (end of security updates). Source: Microsoft Learn lifecycle pages.
# Keys are OS build numbers. Update this table with each release.
# ---------------------------------------------------------------------------
WIN11_HOME_PRO = {22000: ("21H2", "2023-10-10"), 22621: ("22H2", "2024-10-08"),
                  22631: ("23H2", "2025-11-11"), 26100: ("24H2", "2026-10-13"),
                  26200: ("25H2", "2027-10-12"), 28000: ("26H1", "2028-03-14")}
WIN11_ENTERPRISE = {22000: ("21H2", "2024-10-08"), 22621: ("22H2", "2025-10-14"),
                    22631: ("23H2", "2026-11-10"), 26100: ("24H2", "2027-10-12"),
                    26200: ("25H2", "2028-10-10")}
WIN10_END = "2025-10-14"
WIN10_LTSC = {17763: ("LTSC 2019", "2029-01-09"), 19044: ("LTSC 2021", "2027-01-12"),
              14393: ("LTSB 2016", "2026-10-13")}
SERVER = {9200: ("Server 2012", "2023-10-10"), 9600: ("Server 2012 R2", "2023-10-10"),
          14393: ("Server 2016", "2027-01-12"), 17763: ("Server 2019", "2029-01-09"),
          20348: ("Server 2022", "2031-10-14"), 26100: ("Server 2025", "2034-10-10")}
OLD_SERVER_END = "2020-01-14"   # 2008 R2 and older


def _d(s: str) -> date:
    return date.fromisoformat(s)


def _parse_dt(s) -> datetime | None:
    if not s or not isinstance(s, str):
        return None
    try:
        return datetime.fromisoformat(s[:19])
    except ValueError:
        return None


def _err(section) -> bool:
    return not isinstance(section, dict) or "error" in section


def _support_status(name: str, end: str, today: date) -> tuple[Status, str]:
    left = (_d(end) - today).days
    if left < 0:
        return Status.FAIL, f"{name}: security updates ended on {_d(end):%d %b %Y}."
    if left <= 180:
        return Status.WARN, f"{name}: security updates end on {_d(end):%d %b %Y} ({left} days)."
    return Status.PASS, f"{name}: supported until {_d(end):%d %b %Y}."


def check_os_support(f: dict, today: date) -> Finding:
    os_ = f.get("os") or {}
    why = "An unsupported Windows version no longer gets security fixes, so every new hole stays open."
    base = dict(id="os_support", category=CAT_OS, title="Windows version is supported", weight=3, why=why)
    if _err(os_):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not read the Windows version.")
    cap = os_.get("caption") or "Windows"
    build = int(os_.get("build") or 0)
    disp = os_.get("display_ver") or ""
    is_server = int(os_.get("product_type") or 1) != 1
    label = f"{cap} {disp}".strip() + f" (build {build}.{os_.get('ubr') or 0})"
    fix_upgrade = "Install the latest Windows feature update (Settings → Windows Update), or plan a replacement."
    if is_server:
        name, end = SERVER.get(build, (None, None))
        if not name:
            if build < 9200:
                st, txt = Status.FAIL, f"{label}: security updates ended in January 2020 or earlier."
            else:
                return Finding(**base, status=Status.INFO, detail=f"{label}: check its support date at "
                               "learn.microsoft.com/lifecycle.")
        else:
            st, txt = _support_status(label, end, today)
        return Finding(**base, status=st, detail=txt, fix="" if st == Status.PASS else
                       "Plan an upgrade to a supported Windows Server version. Extended Security Updates (ESU) "
                       "can cover some versions for a fee.")
    if build >= 22000:
        enterprise = any(w in cap for w in ("Enterprise", "Education"))
        table = WIN11_ENTERPRISE if enterprise else WIN11_HOME_PRO
        if build in table:
            ver, end = table[build]
            st, txt = _support_status(label, end, today)
        elif build > max(table):
            st, txt = Status.PASS, f"{label}: a newer Windows 11 version."
        else:
            st, txt = Status.WARN, f"{label}: unknown Windows 11 build; check it is supported."
        return Finding(**base, status=st, detail=txt, fix="" if st == Status.PASS else fix_upgrade)
    if build >= 10240:
        if "LTS" in cap and build in WIN10_LTSC:
            name, end = WIN10_LTSC[build]
            st, txt = _support_status(label, end, today)
            return Finding(**base, status=st, detail=txt, fix="" if st == Status.PASS else fix_upgrade)
        st, txt = _support_status(label, WIN10_END, today)
        if st == Status.FAIL:
            txt += (" Only computers enrolled in Microsoft's paid or consumer Extended Security Updates (ESU) "
                    "programme still get security fixes.")
        return Finding(**base, status=st, detail=txt, fix="" if st == Status.PASS else
                       "Upgrade to Windows 11 if the hardware supports it, enrol in Windows 10 ESU as a stop-gap, "
                       "or replace the computer.")
    return Finding(**base, status=Status.FAIL, detail=f"{label}: this Windows version has been out of support "
                   "for years.", fix="Replace or upgrade this computer.")


def check_updates_recent(f: dict, today: date) -> Finding:
    base = dict(id="updates_recent", category=CAT_OS, title="Updates installed recently", weight=3,
                why="Microsoft releases security fixes every month; a computer that isn't updating is exposed.")
    cands = [_parse_dt((f.get("update_history") or {}).get("last_success")),
             _parse_dt((f.get("hotfix") or {}).get("last_date"))]
    cands = [c for c in cands if c]
    if not cands:
        return Finding(**base, status=Status.UNKNOWN, detail="Could not find when updates were last installed.")
    last = max(cands)
    age = (today - last.date()).days
    txt = f"Last update installed on {last:%d %b %Y} ({age} days ago)."
    if age <= 35:
        return Finding(**base, status=Status.PASS, detail=txt)
    fix = "Open Settings → Windows Update, install everything and restart. Check that updates aren't paused or blocked by policy."
    return Finding(**base, status=Status.WARN if age <= 60 else Status.FAIL, detail=txt, fix=fix)


def check_pending_updates(f: dict) -> Finding | None:
    pu = f.get("pending_updates")
    if pu is None:
        return None
    base = dict(id="pending_updates", category=CAT_OS, title="No updates waiting", weight=2,
                why="Updates that are found but not installed don't protect the computer.")
    if _err(pu):
        return Finding(**base, status=Status.UNKNOWN, detail="Windows Update search failed: " + str(pu.get("error", ""))[:200])
    items = pu.get("items") or []
    if isinstance(items, dict):
        items = [items]
    n = int(pu.get("count") or 0)
    if n == 0:
        return Finding(**base, status=Status.PASS, detail="Windows Update found no missing updates.")
    sec = [i for i in items if i.get("security") or (i.get("severity") or "") in ("Critical", "Important")]
    titles = [i.get("title", "") for i in items][:15]
    return Finding(**base, status=Status.FAIL if sec else Status.WARN, items=titles,
                   detail=f"{n} update(s) waiting, {len(sec)} of them security updates.",
                   fix="Install the waiting updates from Settings → Windows Update and restart.")


def check_pending_reboot(f: dict) -> Finding:
    base = dict(id="pending_reboot", category=CAT_OS, title="No restart pending", weight=1,
                why="Many updates only take effect after a restart.")
    pr = f.get("pending_reboot") or {}
    if _err(pr):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not check.")
    if pr.get("pending"):
        return Finding(**base, status=Status.WARN, detail="Windows is waiting for a restart to finish installing updates.",
                       fix="Restart the computer.")
    return Finding(**base, status=Status.PASS, detail="No restart is pending.")


def _other_av(f: dict) -> list[dict]:
    items = _list(f.get("av_products"), "items")
    return [p for p in items if "defender" not in (p.get("name") or "").lower()]


def check_antivirus(f: dict) -> list[Finding]:
    out = []
    d = f.get("defender") or {}
    others = [p for p in _other_av(f) if p.get("enabled")]
    defender_active = (not _err(d)) and (d.get("am_running_mode") in ("Normal", "EDR Block Mode")) and d.get("realtime")
    base = dict(id="antivirus", category=CAT_AV, title="Antivirus is on", weight=3,
                why="Real-time antivirus blocks most common malware and ransomware before it runs.")
    if defender_active:
        out.append(Finding(**base, status=Status.PASS, detail="Microsoft Defender Antivirus is active with real-time protection."))
    elif others:
        out.append(Finding(**base, status=Status.PASS, detail="Active antivirus: " + ", ".join(p["name"] for p in others) + "."))
    elif _err(d) and _err(f.get("av_products") or {}):
        out.append(Finding(**base, status=Status.UNKNOWN, detail="Could not read the antivirus status."))
    else:
        mode = d.get("am_running_mode") or "unknown"
        why_off = "real-time protection is off" if mode == "Normal" else f"Defender is in '{mode}' mode"
        out.append(Finding(**base, status=Status.FAIL, detail=f"No active antivirus found ({why_off}).",
                           fix="Turn on Microsoft Defender real-time protection (Windows Security → Virus & threat "
                               "protection), or make sure your other antivirus is installed and running."))
    sig = dict(id="av_signatures", category=CAT_AV, title="Antivirus definitions are current", weight=2,
               why="Out-of-date definitions miss new malware.")
    if defender_active:
        age = d.get("signature_age_days")
        if age is None:
            out.append(Finding(**sig, status=Status.UNKNOWN, detail="Could not read the definition age."))
        else:
            age = int(age)
            st = Status.PASS if age <= 3 else Status.WARN if age <= 7 else Status.FAIL
            out.append(Finding(**sig, status=st, detail=f"Defender definitions are {age} day(s) old.",
                               fix="" if st == Status.PASS else "Run Windows Update or 'Check for updates' in Windows Security."))
        tam = dict(id="tamper", category=CAT_AV, title="Tamper Protection is on", weight=1,
                   why="Stops malware and users from switching Defender off.")
        if d.get("tamper"):
            out.append(Finding(**tam, status=Status.PASS, detail="Tamper Protection is on."))
        else:
            out.append(Finding(**tam, status=Status.WARN, detail="Tamper Protection is off.",
                               fix="Windows Security → Virus & threat protection settings → Tamper Protection: On "
                                   "(or enforce it from Intune / Defender for Business)."))
    elif others:
        stale = [p["name"] for p in others if not p.get("up_to_date")]
        out.append(Finding(**sig, status=Status.WARN if stale else Status.PASS,
                           detail=("Reported out of date: " + ", ".join(stale)) if stale else "Your antivirus reports it is up to date.",
                           fix="Update your antivirus definitions." if stale else ""))
    return out


def check_firewall(f: dict) -> Finding:
    base = dict(id="firewall", category=CAT_AV, title="Firewall is on for all networks", weight=3,
                why="The firewall blocks connections from other devices on the network, including infected ones.")
    fw = f.get("firewall") or {}
    if _err(fw):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not read the firewall status.")
    profiles = fw.get("profiles") or []
    if isinstance(profiles, dict):
        profiles = [profiles]
    off = [p.get("name") for p in profiles if not p.get("enabled")]
    if not profiles:
        return Finding(**base, status=Status.UNKNOWN, detail="No firewall profiles found.")
    if off:
        return Finding(**base, status=Status.FAIL, detail="Firewall is OFF for: " + ", ".join(off) + ".",
                       fix="Windows Security → Firewall & network protection: turn it on for every profile "
                           "(Domain, Private, Public). If another firewall product replaces it, check that one is on.")
    return Finding(**base, status=Status.PASS, detail="On for " + ", ".join(p.get("name") for p in profiles) + ".")


BITLOCKER_STATES = {1: (Status.PASS, "BitLocker is on."), 6: (Status.PASS, "BitLocker is on."),
                    2: (Status.FAIL, "The system drive is not encrypted."),
                    3: (Status.WARN, "Encryption is in progress."),
                    4: (Status.FAIL, "The drive is being decrypted."),
                    5: (Status.WARN, "BitLocker protection is suspended."),
                    8: (Status.FAIL, "The drive is encrypted but not protected yet (waiting for activation): "
                                     "the key is stored unprotected.")}


def check_bitlocker(f: dict) -> Finding:
    base = dict(id="bitlocker", category=CAT_DISK, title="System drive is encrypted (BitLocker)", weight=3,
                why="If the laptop is lost or stolen, encryption keeps the data unreadable.")
    b = f.get("bitlocker") or {}
    if _err(b):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not read the encryption status.")
    drive = b.get("drive") or "C:"
    fix = ("Turn on BitLocker or Device encryption (Settings → Privacy & security → Device encryption, or "
           "Control Panel → BitLocker) and save the recovery key in Entra ID / Active Directory or a safe place.")
    if b.get("status") == "On":
        return Finding(**base, status=Status.PASS, detail=f"{drive} BitLocker is on" +
                       (f" ({b.get('method')})." if b.get("method") else "."))
    if b.get("status") == "Off" and b.get("volume_status") == "FullyEncrypted":
        return Finding(**base, status=Status.WARN, detail=f"{drive} is encrypted but protection is suspended or waiting "
                       "for activation.", fix=fix)
    val = b.get("protection")
    try:
        val = int(val) if val is not None else None
    except (TypeError, ValueError):
        val = None
    if val in BITLOCKER_STATES:
        st, txt = BITLOCKER_STATES[val]
        return Finding(**base, status=st, detail=f"{drive} {txt}", fix="" if st == Status.PASS else fix)
    if b.get("status") == "Off":
        return Finding(**base, status=Status.FAIL, detail=f"{drive} is not encrypted.", fix=fix)
    return Finding(**base, status=Status.UNKNOWN, detail="Windows did not report the encryption state "
                   "(this edition may not support BitLocker). Run as administrator for a full check.")


def check_secure_boot(f: dict) -> Finding:
    base = dict(id="secure_boot", category=CAT_DISK, title="Secure Boot is on", weight=2,
                why="Secure Boot stops bootkits and rootkits from loading before Windows.")
    sb = f.get("secure_boot") or {}
    v = None if _err(sb) else sb.get("enabled")
    if v == 1:
        return Finding(**base, status=Status.PASS, detail="Secure Boot is on.")
    if v == 0:
        return Finding(**base, status=Status.FAIL, detail="Secure Boot is off.",
                       fix="Turn on Secure Boot in the computer's UEFI/BIOS settings (check BitLocker recovery key first).")
    return Finding(**base, status=Status.WARN, detail="Secure Boot state not reported: the computer may boot in "
                   "legacy BIOS mode or not support Secure Boot.",
                   fix="Check the firmware settings; switch to UEFI with Secure Boot where possible.")


def check_tpm(f: dict) -> Finding:
    base = dict(id="tpm", category=CAT_DISK, title="TPM security chip is ready", weight=1,
                why="The TPM protects encryption keys and Windows Hello credentials.")
    t = f.get("tpm") or {}
    if _err(t):
        return Finding(**base, status=Status.UNKNOWN, detail="Needs administrator rights to check."
                       if "admin" in str(t.get("error", "")) else "Could not read the TPM status.")
    if t.get("present") and t.get("ready"):
        return Finding(**base, status=Status.PASS, detail="TPM is present and ready.")
    if t.get("present"):
        return Finding(**base, status=Status.WARN, detail="TPM is present but not ready.",
                       fix="Open tpm.msc and prepare the TPM, or enable it in the firmware.")
    return Finding(**base, status=Status.WARN, detail="No TPM found.", fix="Enable the TPM (fTPM / PTT) in the firmware settings.")


def check_lsa(f: dict) -> Finding:
    base = dict(id="lsa", category=CAT_DISK, title="Credential protection (LSA protection / Credential Guard)", weight=1,
                why="Makes it much harder for attackers to steal passwords and tokens from memory.")
    l = f.get("lsa") or {}
    if _err(l):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not check.")
    vbs = l.get("vbs_running")
    if isinstance(vbs, dict):
        vbs = None
    vbs = vbs if isinstance(vbs, list) else ([vbs] if vbs is not None else [])
    cg = 1 in vbs
    ppl = l.get("run_as_ppl") in (1, 2)
    if cg or ppl:
        parts = (["Credential Guard running"] if cg else []) + (["LSA protection on"] if ppl else [])
        return Finding(**base, status=Status.PASS, detail=", ".join(parts) + ".")
    return Finding(**base, status=Status.WARN, detail="Neither LSA protection nor Credential Guard is on.",
                   fix="Turn on Local Security Authority protection (Windows Security → Device security → Core "
                       "isolation) or deploy it by policy. Test line-of-business apps first.")


def _list(section, key) -> list:
    if _err(section or {}):
        return []
    v = (section or {}).get(key) or []
    return [v] if isinstance(v, dict) else list(v)


def check_local_admins(f: dict) -> list[Finding]:
    out = []
    la = f.get("local_admins") or {}
    base = dict(id="local_admins", category=CAT_ACC, title="Few local administrators", weight=2,
                why="Every administrator account is a way to take over the whole computer.")
    if _err(la):
        out.append(Finding(**base, status=Status.UNKNOWN, detail="Could not list the Administrators group."))
    else:
        members = _list(la, "members")
        users = {u.get("sid"): u for u in _list(f.get("local_users"), "users")}
        names = []
        people = 0
        for m in members:
            sid = m.get("sid") or ""
            local = users.get(sid)
            if sid.endswith("-500") and local and not local.get("enabled"):
                continue  # disabled built-in Administrator
            if local and not local.get("enabled"):
                continue
            names.append(f"{m.get('name')} ({m.get('source') or m.get('type')})")
            if (m.get("type") or "").lower() == "user":
                people += 1
        current = (f.get("user") or "").lower()
        me_admin = any((m.get("name") or "").lower() == current for m in members)
        if people <= 2:
            st, txt = Status.PASS, f"{len(names)} enabled member(s)."
        elif people <= 4:
            st, txt = Status.WARN, f"{people} user accounts have administrator rights."
        else:
            st, txt = Status.FAIL, f"{people} user accounts have administrator rights."
        fix = "" if st == Status.PASS else ("Remove administrator rights from everyone who doesn't need them; "
                                            "give IT a separate admin account or use LAPS.")
        if me_admin:
            txt += " The signed-in user is a local administrator."
            if st == Status.PASS:
                st = Status.WARN
            fix = (fix + " " if fix else "") + "Use a standard account for daily work (email, browsing) and a separate admin account for IT tasks."
        out.append(Finding(**base, status=st, detail=txt, fix=fix, items=names))

    lu = _list(f.get("local_users"), "users")
    bi = next((u for u in lu if (u.get("sid") or "").endswith("-500")), None)
    b2 = dict(id="builtin_admin", category=CAT_ACC, title="Built-in Administrator account is disabled", weight=2,
              why="Attackers know this account's name and guess its password.")
    if bi is None:
        out.append(Finding(**b2, status=Status.UNKNOWN, detail="Could not read local accounts."))
    elif bi.get("enabled"):
        out.append(Finding(**b2, status=Status.WARN, detail=f"The built-in account '{bi.get('name')}' is enabled.",
                           fix="Disable it, or manage its password with LAPS so it is unique and rotated."))
    else:
        out.append(Finding(**b2, status=Status.PASS, detail="Disabled."))

    g = f.get("guest") or {}
    g2 = dict(id="guest", category=CAT_ACC, title="Guest account is disabled", weight=2,
              why="The Guest account lets anyone sign in without a password.")
    if _err(g):
        out.append(Finding(**g2, status=Status.UNKNOWN, detail="Could not check."))
    elif g.get("enabled"):
        out.append(Finding(**g2, status=Status.FAIL, detail="The Guest account is enabled.", fix="Disable the Guest account."))
    else:
        out.append(Finding(**g2, status=Status.PASS, detail="Disabled."))

    nopw = [u.get("name") for u in lu if u.get("enabled") and u.get("password_required") is False]
    if nopw:
        out.append(Finding(id="no_password", category=CAT_ACC, title="Every account needs a password", weight=2,
                           status=Status.FAIL, detail="Enabled accounts that may have no password: " + ", ".join(nopw) + ".",
                           fix="Set a password (or disable the account).",
                           why="An account without a password can be used by anyone on the network."))
    return out


def joined(f: dict) -> tuple[bool, bool]:
    j = f.get("join") or {}
    cs = f.get("computer_system") or {}
    ad = (j.get("domain_joined") == "YES") or bool(cs.get("part_of_domain"))
    entra = j.get("azure_ad_joined") == "YES"
    return ad, entra


def check_laps(f: dict) -> Finding:
    base = dict(id="laps", category=CAT_ACC, title="Local admin password is managed (LAPS)", weight=2,
                why="LAPS gives every computer a unique, rotating local admin password, so one stolen password "
                    "doesn't open every PC.")
    l = f.get("laps") or {}
    ad, entra = joined(f)
    if _err(l):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not check.")
    if l.get("windows_laps_policy") or l.get("legacy_laps") == 1:
        kind = "Windows LAPS" if l.get("windows_laps_policy") else "legacy Microsoft LAPS"
        return Finding(**base, status=Status.PASS, detail=f"{kind} policy found.")
    if not (ad or entra):
        return Finding(**base, status=Status.INFO, detail="Not joined to a domain or Entra ID; LAPS needs one of them.")
    return Finding(**base, status=Status.WARN, detail="No LAPS policy found on a managed computer.",
                   fix="Deploy Windows LAPS by Intune or Group Policy, backing the password up to Entra ID or Active Directory.")


def check_password_policy(f: dict) -> Finding:
    base = dict(id="password_policy", category=CAT_ACC, title="Local password and lockout policy", weight=1,
                why="Short passwords and unlimited guesses make local accounts easy to break into.")
    pp = f.get("password_policy") or {}
    raw = {} if _err(pp) else (pp.get("raw") or {})
    ad, entra = joined(f)
    mn = raw.get("Minimum password length")
    lock = raw.get("Lockout threshold")
    if mn is None:
        return Finding(**base, status=Status.UNKNOWN, detail="Could not read the local policy (non-English Windows "
                       "or no permission).")
    try:
        mn_i = int(mn)
    except ValueError:
        mn_i = 0
    problems = []
    if mn_i < 8:
        problems.append(f"minimum password length is {mn_i}")
    elif mn_i < 12:
        problems.append(f"minimum password length is {mn_i} (12+ recommended)")
    if (lock or "").lower() in ("never", "0"):
        problems.append("no account lockout after failed passwords")
    txt = f"Minimum length {mn}, lockout threshold {lock}."
    if entra and not ad:
        txt += " Entra ID accounts follow your Microsoft 365 policy, not this local policy."
    if not problems:
        return Finding(**base, status=Status.PASS, detail=txt)
    st = Status.FAIL if mn_i < 8 and not (entra or ad) else Status.WARN
    return Finding(**base, status=st, detail=txt + " Issues: " + "; ".join(problems) + ".",
                   fix="Set a minimum length of 12+ and a lockout threshold (for example 10 attempts) by Group "
                       "Policy, Intune or Local Security Policy.")


def check_uac(f: dict) -> Finding:
    base = dict(id="uac", category=CAT_ACC, title="User Account Control (UAC) is on", weight=2,
                why="UAC asks before programs get administrator rights, which stops a lot of silent malware.")
    u = f.get("uac") or {}
    if _err(u):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not check.")
    if u.get("enable_lua") == 0:
        return Finding(**base, status=Status.FAIL, detail="UAC is turned off.",
                       fix="Turn UAC back on (policy 'Run all administrators in Admin Approval Mode') and restart.")
    if u.get("consent_admin") == 0:
        return Finding(**base, status=Status.FAIL, detail="Administrators are elevated without any prompt.",
                       fix="Set UAC to at least 'Notify me only when apps try to make changes'.")
    return Finding(**base, status=Status.PASS, detail="UAC is on.")


def check_screen_lock(f: dict) -> Finding:
    base = dict(id="screen_lock", category=CAT_ACC, title="Screen locks automatically", weight=1,
                why="An unlocked, unattended screen gives anyone walking by full access.")
    u = f.get("uac") or {}
    s = f.get("screen_lock") or {}

    def num(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return None
    inactivity = num(u.get("inactivity_timeout")) if not _err(u) else None
    if inactivity and 0 < inactivity <= 900:
        return Finding(**base, status=Status.PASS, detail=f"Policy locks the computer after {inactivity // 60 or 1} min of inactivity.")
    if not _err(s):
        active = num(s.get("pol_active")) if s.get("pol_active") is not None else num(s.get("active"))
        secure = num(s.get("pol_secure")) if s.get("pol_secure") is not None else num(s.get("secure"))
        timeout = num(s.get("pol_timeout")) if s.get("pol_timeout") is not None else num(s.get("timeout"))
        if active == 1 and secure == 1 and timeout and timeout <= 900:
            return Finding(**base, status=Status.PASS, detail=f"Screen saver locks after {timeout // 60 or 1} min.")
    return Finding(**base, status=Status.WARN, detail="No automatic lock within 15 minutes was found "
                   "(Windows sleep settings or Dynamic Lock may still lock the screen).",
                   fix="Set 'Interactive logon: Machine inactivity limit' to 900 seconds or less by Intune or Group Policy.")


def check_smb1(f: dict) -> Finding:
    base = dict(id="smb1", category=CAT_NET, title="SMBv1 is disabled", weight=3,
                why="SMBv1 is the 30-year-old file-sharing protocol that WannaCry and NotPetya spread through.")
    s = f.get("smb1") or {}
    if _err(s):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not check.")
    if s.get("server_enabled") is True or s.get("registry") == 1:
        return Finding(**base, status=Status.FAIL, detail="The SMBv1 server is enabled.",
                       fix="Remove the 'SMB 1.0/CIFS File Sharing Support' Windows feature (or run "
                           "Set-SmbServerConfiguration -EnableSMB1Protocol $false as admin), then restart.")
    client = (s.get("client_driver") or "").lower()
    if client and client not in ("absent", "disabled"):
        return Finding(**base, status=Status.WARN, detail="The SMBv1 client driver is installed.",
                       fix="Remove the 'SMB 1.0/CIFS Client' Windows feature unless an old NAS or printer needs it.")
    if s.get("server_enabled") is None and s.get("registry") is None and not client:
        return Finding(**base, status=Status.UNKNOWN, detail="Run as administrator for a full check.")
    return Finding(**base, status=Status.PASS, detail="SMBv1 is not enabled.")


def check_rdp(f: dict) -> Finding:
    base = dict(id="rdp", category=CAT_NET, title="Remote Desktop is off or secured with NLA", weight=2,
                why="Exposed Remote Desktop is one of the most common ways ransomware gangs get in.")
    r = f.get("rdp") or {}
    if _err(r):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not check.")
    deny = r.get("pol_deny") if r.get("pol_deny") is not None else r.get("deny")
    if deny == 1:
        return Finding(**base, status=Status.PASS, detail="Remote Desktop is off.")
    nla = r.get("pol_nla") if r.get("pol_nla") is not None else r.get("nla")
    port = r.get("port")
    if nla == 1:
        return Finding(**base, status=Status.PASS, detail=f"Remote Desktop is ON (port {port}) with Network Level "
                       "Authentication. Make sure it is reachable only through VPN or a gateway.")
    return Finding(**base, status=Status.FAIL, detail=f"Remote Desktop is ON (port {port}) WITHOUT Network Level Authentication.",
                   fix="Require NLA (System → Remote Desktop → Advanced), or turn Remote Desktop off if not needed. "
                       "Never expose port 3389 directly to the internet.")


def check_smb_signing(f: dict) -> Finding:
    base = dict(id="smb_signing", category=CAT_NET, title="SMB signing is required", weight=1,
                why="Signing stops attackers on the network from tampering with or relaying file-sharing traffic.")
    s = f.get("smb_signing") or {}
    if _err(s):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not check.")
    srv, cli = s.get("server_required"), s.get("client_required")
    if srv == 1 and cli == 1:
        return Finding(**base, status=Status.PASS, detail="Required for both incoming and outgoing connections.")
    missing = [n for n, v in (("incoming (server)", srv), ("outgoing (client)", cli)) if v != 1]
    return Finding(**base, status=Status.WARN, detail="Not required for: " + ", ".join(missing) + ".",
                   fix="Enable 'Microsoft network server/client: Digitally sign communications (always)' by policy. "
                       "Windows 11 24H2 and later require it by default.")


RISKY_PORTS = {21: "FTP", 23: "Telnet", 69: "TFTP", 5900: "VNC", 5901: "VNC", 5902: "VNC", 1433: "SQL Server",
               3306: "MySQL", 5985: "WinRM (HTTP)", 3389: "Remote Desktop"}
ALARM_PORTS = {21, 23, 69, 5900, 5901, 5902}


def check_ports(f: dict) -> Finding:
    base = dict(id="ports", category=CAT_NET, title="No risky services listening", weight=1,
                why="Old services like Telnet, FTP and VNC send passwords in clear text or are easy to attack.")
    lp = f.get("listening") or {}
    if _err(lp):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not list listening ports.")
    ports = lp.get("ports") or []
    if isinstance(ports, int):
        ports = [ports]
    found = sorted(p for p in ports if p in RISKY_PORTS)
    items = [f"{p} ({RISKY_PORTS[p]})" for p in found]
    alarm = [p for p in found if p in ALARM_PORTS]
    if alarm:
        return Finding(**base, status=Status.WARN, items=items,
                       detail="Risky services are listening: " + ", ".join(f"{p} ({RISKY_PORTS[p]})" for p in alarm) + ".",
                       fix="Uninstall or stop services you don't need, and block them in the firewall.")
    return Finding(**base, status=Status.PASS, items=items,
                   detail=("Listening services worth knowing about: " + ", ".join(items) + ".") if items
                   else "No risky services found listening.")


def check_autorun(f: dict) -> Finding:
    base = dict(id="autorun", category=CAT_NET, title="AutoRun is disabled for all drives", weight=1,
                why="AutoRun can start malware from a USB stick as soon as it is plugged in.")
    a = f.get("autorun") or {}
    if _err(a):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not check.")
    if a.get("hklm") == 255 or a.get("hkcu") == 255:
        return Finding(**base, status=Status.PASS, detail="AutoRun is disabled for all drive types.")
    return Finding(**base, status=Status.WARN, detail="AutoRun is not disabled by policy for all drive types.",
                   fix="Set the policy 'Turn off AutoPlay' to All drives (Intune or Group Policy).")


def check_ps2(f: dict) -> Finding:
    base = dict(id="ps2", category=CAT_NET, title="PowerShell 2.0 is removed", weight=1,
                why="Attackers use the old PowerShell 2.0 engine to avoid modern logging and antivirus scanning.")
    p = f.get("ps2") or {}
    if _err(p):
        return Finding(**base, status=Status.UNKNOWN, detail="Could not check.")
    if p.get("engine"):
        return Finding(**base, status=Status.WARN, detail="The PowerShell 2.0 engine is installed.",
                       fix="Remove the 'Windows PowerShell 2.0' Windows feature.")
    return Finding(**base, status=Status.PASS, detail="Not installed.")


def check_management(f: dict) -> Finding:
    ad, entra = joined(f)
    j = f.get("join") or {}
    if entra and ad:
        txt = "Hybrid joined (Active Directory and Entra ID)."
    elif entra:
        txt = "Joined to Entra ID" + (f" ({j.get('tenant_name')})." if j.get("tenant_name") else ".")
    elif ad:
        txt = f"Joined to the Active Directory domain {(f.get('computer_system') or {}).get('domain', '')}."
    else:
        txt = "Not joined to a domain or Entra ID (standalone / workgroup)."
    st = Status.INFO
    fix = "" if (ad or entra) else ("A business computer is easier to secure and recover when it is joined to "
                                    "Entra ID and managed with Intune (or a domain).")
    return Finding(id="join", category=CAT_MGMT, title="Central management", weight=0, status=st, detail=txt, fix=fix,
                   why="Managed computers get policies, encryption keys and updates centrally.")


def evaluate(f: dict, today: date | None = None) -> list[Finding]:
    today = today or date.today()
    out: list[Finding] = [check_os_support(f, today), check_updates_recent(f, today)]
    pu = check_pending_updates(f)
    if pu:
        out.append(pu)
    out.append(check_pending_reboot(f))
    out += check_antivirus(f)
    out.append(check_firewall(f))
    out += [check_bitlocker(f), check_secure_boot(f), check_tpm(f), check_lsa(f)]
    out += check_local_admins(f)
    out += [check_laps(f), check_password_policy(f), check_uac(f), check_screen_lock(f)]
    out += [check_smb1(f), check_rdp(f), check_smb_signing(f), check_ports(f), check_autorun(f), check_ps2(f)]
    out.append(check_management(f))
    return out


CRITICAL_CAP = 60   # any failed critical check (weight 3) keeps the score in "At risk"


def score(findings: list[Finding]) -> int | None:
    """Weighted share of passed checks (warnings count half). A failed critical check caps it at 60."""
    total = got = 0.0
    for x in findings:
        if x.status in SCORE_FACTOR and x.weight:
            total += x.weight
            got += x.weight * SCORE_FACTOR[x.status]
    if not total:
        return None
    value = round(100 * got / total)
    if any(x.status == Status.FAIL and x.weight >= 3 for x in findings):
        value = min(value, CRITICAL_CAP)
    return value


def grade(value: int | None) -> tuple[str, str]:
    """(label, colour hex)."""
    if value is None:
        return "No score", "#616161"
    if value >= 85:
        return "Good", "#1e7d32"
    if value >= 65:
        return "Needs attention", "#b26a00"
    return "At risk", "#c62828"


def summary_counts(findings: list[Finding]) -> dict[str, int]:
    out = {s.value: 0 for s in Status}
    for x in findings:
        out[x.status.value] += 1
    return out
