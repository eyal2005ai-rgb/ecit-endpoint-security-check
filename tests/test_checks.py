import copy
from datetime import date

import pytest

from app import checks
from app.checks import Status

TODAY = date(2026, 11, 29)

GOOD = {
    "is_admin": True, "computer": "PC-01", "user": "CONTOSO\\dana",
    "os": {"caption": "Microsoft Windows 11 Pro", "build": 26200, "ubr": 7000, "display_ver": "25H2",
           "product_type": 1},
    "computer_system": {"manufacturer": "Dell", "model": "Latitude", "domain": "WORKGROUP", "part_of_domain": False},
    "join": {"azure_ad_joined": "YES", "domain_joined": "NO", "tenant_name": "Contoso"},
    "hotfix": {"last_id": "KB1", "last_date": "2026-11-12T00:00:00"},
    "update_history": {"last_success": "2026-11-20T10:00:00"},
    "pending_reboot": {"pending": False},
    "defender": {"am_running_mode": "Normal", "antivirus_enabled": True, "realtime": True, "tamper": True,
                 "signature_age_days": 0},
    "av_products": {"items": [{"name": "Windows Defender", "enabled": True, "up_to_date": True}]},
    "firewall": {"profiles": [{"name": "Domain", "enabled": True}, {"name": "Private", "enabled": True},
                              {"name": "Public", "enabled": True}]},
    "bitlocker": {"drive": "C:", "protection": 1, "status": "On", "method": "XtsAes128"},
    "secure_boot": {"enabled": 1}, "tpm": {"present": True, "ready": True},
    "lsa": {"run_as_ppl": 2, "vbs_running": [1, 2]},
    "local_admins": {"members": [{"name": "PC-01\\Administrator", "source": "Local", "type": "User",
                                  "sid": "S-1-5-21-1-2-3-500"},
                                 {"name": "AzureAD\\ITAdmin", "source": "AzureAD", "type": "User", "sid": "S-1-12-1-9"}]},
    "local_users": {"users": [{"name": "Administrator", "enabled": False, "sid": "S-1-5-21-1-2-3-500",
                               "password_required": True},
                              {"name": "Guest", "enabled": False, "sid": "S-1-5-21-1-2-3-501", "password_required": False}]},
    "password_policy": {"raw": {"Minimum password length": "14", "Lockout threshold": "10"}},
    "laps": {"windows_laps_policy": True},
    "uac": {"enable_lua": 1, "consent_admin": 5, "inactivity_timeout": 900},
    "screen_lock": {},
    "smb1": {"registry": None, "server_enabled": False, "client_driver": "absent"},
    "smb_signing": {"server_required": 1, "client_required": 1},
    "rdp": {"deny": 1, "nla": 1, "port": 3389},
    "guest": {"enabled": False},
    "autorun": {"hklm": 255},
    "ps2": {"engine": None},
    "listening": {"ports": [135, 445, 5040]},
}


def by_id(findings):
    return {f.id: f for f in findings}


def test_good_machine_scores_100():
    f = checks.evaluate(GOOD, TODAY)
    bad = [x for x in f if x.status in (Status.FAIL, Status.WARN, Status.UNKNOWN)]
    assert not bad, [(x.id, x.detail) for x in bad]
    assert checks.score(f) == 100
    assert checks.grade(100)[0] == "Good"


def test_windows10_is_out_of_support():
    g = copy.deepcopy(GOOD)
    g["os"] = {"caption": "Microsoft Windows 10 Pro", "build": 19045, "display_ver": "22H2", "product_type": 1}
    x = checks.check_os_support(g, TODAY)
    assert x.status == Status.FAIL and "ESU" in x.detail


def test_windows10_ltsc_2021_still_supported():
    g = {"os": {"caption": "Microsoft Windows 10 Enterprise LTSC 2021", "build": 19044, "product_type": 1}}
    assert checks.check_os_support(g, TODAY).status == Status.WARN  # ends Jan 2027: within 180 days


@pytest.mark.parametrize("build,caption,expected", [
    (26100, "Microsoft Windows 11 Pro", Status.FAIL),          # 24H2 Home/Pro ended Oct 2026
    (26100, "Microsoft Windows 11 Enterprise", Status.PASS),   # until Oct 2027
    (22631, "Microsoft Windows 11 Enterprise", Status.FAIL),   # ended 10 Nov 2026
    (26200, "Microsoft Windows 11 Home", Status.PASS),
    (28000, "Microsoft Windows 11 Pro", Status.PASS),
    (29000, "Microsoft Windows 11 Pro", Status.PASS),
])
def test_windows11_lifecycle(build, caption, expected):
    g = {"os": {"caption": caption, "build": build, "product_type": 1}}
    assert checks.check_os_support(g, TODAY).status == expected


def test_server_lifecycle():
    s = lambda b: {"os": {"caption": "Microsoft Windows Server", "build": b, "product_type": 3}}
    assert checks.check_os_support(s(9600), TODAY).status == Status.FAIL
    assert checks.check_os_support(s(14393), TODAY).status == Status.WARN   # Jan 2027
    assert checks.check_os_support(s(20348), TODAY).status == Status.PASS


def test_update_age():
    g = copy.deepcopy(GOOD)
    g["update_history"] = {"last_success": "2026-09-01T00:00:00"}
    g["hotfix"] = {"last_date": "2026-08-01T00:00:00"}
    assert checks.check_updates_recent(g, TODAY).status == Status.FAIL
    g["update_history"] = {"error": "x"}
    g["hotfix"] = {}
    assert checks.check_updates_recent(g, TODAY).status == Status.UNKNOWN


def test_pending_updates_only_when_searched():
    assert checks.check_pending_updates(GOOD) is None
    g = dict(GOOD, pending_updates={"count": 1, "items": {"title": "2026-11 Cumulative", "security": True}})
    assert checks.check_pending_updates(g).status == Status.FAIL


def test_antivirus_off_and_third_party():
    g = copy.deepcopy(GOOD)
    g["defender"] = {"am_running_mode": "Passive Mode", "realtime": False}
    g["av_products"] = {"items": [{"name": "ESET Security", "enabled": True, "up_to_date": True}]}
    r = by_id(checks.check_antivirus(g))
    assert r["antivirus"].status == Status.PASS and "ESET" in r["antivirus"].detail
    g["av_products"] = {"items": []}
    assert by_id(checks.check_antivirus(g))["antivirus"].status == Status.FAIL


def test_firewall_profile_off():
    g = copy.deepcopy(GOOD)
    g["firewall"]["profiles"][2]["enabled"] = False
    x = checks.check_firewall(g)
    assert x.status == Status.FAIL and "Public" in x.detail


@pytest.mark.parametrize("val,expected", [(2, Status.FAIL), (3, Status.WARN), (8, Status.FAIL), (6, Status.PASS),
                                          (None, Status.UNKNOWN)])
def test_bitlocker_states_without_admin(val, expected):
    g = {"bitlocker": {"drive": "C:", "protection": val}}
    assert checks.check_bitlocker(g).status == expected


def test_admins_and_guest():
    g = copy.deepcopy(GOOD)
    g["local_admins"]["members"] += [{"name": f"PC-01\\u{i}", "source": "Local", "type": "User", "sid": f"S-1-5-21-9-{i}"}
                                     for i in range(4)]
    g["local_users"]["users"] += [{"name": f"u{i}", "enabled": True, "sid": f"S-1-5-21-9-{i}", "password_required": True}
                                  for i in range(4)]
    g["guest"] = {"enabled": True}
    r = by_id(checks.check_local_admins(g))
    assert r["local_admins"].status == Status.FAIL
    assert r["guest"].status == Status.FAIL


def test_signed_in_user_admin_is_warning():
    g = copy.deepcopy(GOOD)
    g["user"] = "AzureAD\\ITAdmin"
    assert by_id(checks.check_local_admins(g))["local_admins"].status == Status.WARN


def test_laps_not_applicable_in_workgroup():
    g = copy.deepcopy(GOOD)
    g["laps"] = {"windows_laps_policy": False, "legacy_laps": None}
    assert checks.check_laps(g).status == Status.WARN          # Entra joined
    g["join"] = {"azure_ad_joined": "NO", "domain_joined": "NO"}
    assert checks.check_laps(g).status == Status.INFO


def test_smb1_rdp():
    g = copy.deepcopy(GOOD)
    g["smb1"] = {"server_enabled": True}
    assert checks.check_smb1(g).status == Status.FAIL
    g["rdp"] = {"deny": 0, "nla": 0, "port": 3389}
    assert checks.check_rdp(g).status == Status.FAIL
    g["rdp"] = {"deny": 0, "nla": 1, "port": 3389}
    assert checks.check_rdp(g).status == Status.PASS


def test_risky_ports():
    g = dict(GOOD, listening={"ports": [23, 445]})
    assert checks.check_ports(g).status == Status.WARN


def test_errors_everywhere_never_crash():
    broken = {k: {"error": "boom"} for k in GOOD if isinstance(GOOD[k], dict)}
    f = checks.evaluate(broken, TODAY)
    assert f and all(isinstance(x.status, Status) for x in f)


def test_password_policy_parsing():
    g = copy.deepcopy(GOOD)
    g["join"] = {"azure_ad_joined": "NO", "domain_joined": "NO"}
    g["password_policy"] = {"raw": {"Minimum password length": "0", "Lockout threshold": "Never"}}
    assert checks.check_password_policy(g).status == Status.FAIL


def test_report_pdf(tmp_path):
    from app import report
    f = checks.evaluate(GOOD, TODAY)
    rec = report.build_record(GOOD, f)
    p = report.write_pdf(rec, f, tmp_path)
    assert p.exists() and p.stat().st_size > 3000
    j = report.write_json(rec, tmp_path)
    assert j.exists()


def test_parse_output_with_noise():
    from app import collector
    assert collector.parse_output(b'WARNING: x\r\n{"a": 1}') == {"a": 1}
    with pytest.raises(collector.CollectError):
        collector.parse_output(b"", b"boom")


def test_critical_fail_caps_score():
    g = copy.deepcopy(GOOD)
    g["smb1"] = {"server_enabled": True}
    f = checks.evaluate(g, TODAY)
    assert checks.score(f) == 60 and checks.grade(60)[0] == "At risk"
