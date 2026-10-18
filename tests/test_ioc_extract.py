"""Tests use reserved documentation values (RFC 2606 domains, RFC 5737 and RFC 1918 addresses), the
hashes of the empty file, and a CVE ID only as a format example. One name sits under a real TLD (.zip)
only to test TLD handling; it is not an indicator. No real indicators."""
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ioc_extract as ie  # noqa: E402

EMPTY_MD5 = "d41d8cd98f00b204e9800998ecf8427e"
EMPTY_SHA1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

REPORT = f"""
The fake CAPTCHA told the user to paste a command that fetched hxxps://cdn[.]example[.]com/gate/x.msi
and the loader then beaconed to update.example.net over HTTPS, falling back to 203.0.113.20.
The MSI had SHA-256 {EMPTY_SHA256.upper()} and dropped igfxSDK.exe next to wtsapi32.dll.
Other hashes: {EMPTY_MD5} and {EMPTY_SHA1}. Exploited: CVE-2026-1731. Technique T1204.004, see T1059.
Internal host 10.0.0.5 was involved.
"""


def kinds(iocs):
    return {(i["type"], i["value"]) for i in iocs}


def test_refang():
    assert ie.refang("hxxps://evil[.]example(.)org[:]8080[/]a") == "https://evil.example.org:8080/a"


def test_extracts_every_kind_once():
    got = kinds(ie.extract(REPORT))
    assert ("url", "https://cdn.example.com/gate/x.msi") in got
    assert ("domain", "cdn.example.com") in got          # the URL's host is listed too
    assert ("domain", "update.example.net") in got
    assert ("ipv4", "203.0.113.20") in got
    assert ("sha256", EMPTY_SHA256) in got                # normalised to lower case
    assert ("sha1", EMPTY_SHA1) in got and ("md5", EMPTY_MD5) in got
    assert ("cve", "CVE-2026-1731") in got
    assert ("attack", "T1204.004") in got and ("attack", "T1059") in got


def test_file_names_are_not_domains():
    values = {i["value"] for i in ie.extract(REPORT)}
    assert "igfxsdk.exe" not in values and "wtsapi32.dll" not in values


def test_code_is_not_domains():
    js = ('var u = window.location.href; document.getElementById("c").style.cssText = "x";\n'
          'console.log(data.length); $client.DownloadString(u); obj.items.push(x)')
    assert [i for i in ie.extract(js) if i["type"] == "domain"] == []


def test_tld_file_replaces_builtin_check():
    got = kinds(ie.extract("see api.example.test and cdn.example.com", tlds={"test"}))
    assert ("domain", "api.example.test") in got and ("domain", "cdn.example.com") not in got


def test_hashes_next_to_underscores_and_inside_urls():
    text = f"sample_{EMPTY_SHA256}.bin and https://sandbox.example.com/file/{EMPTY_MD5}/report"
    got = kinds(ie.extract(text))
    assert ("sha256", EMPTY_SHA256) in got and ("md5", EMPTY_MD5) in got
    assert [i for i in ie.extract(text) if i["type"] in ("md5", "sha1", "sha256")].__len__() == 2


def test_ipv4_boundaries():
    got = kinds(ie.extract("OID 1.3.6.1.4.1.311 and version 10.0.19045.1; C2 at 203.0.113.20."))
    assert ("ipv4", "203.0.113.20") in got                # sentence-ending period is fine
    assert not any(k == "ipv4" and v.startswith(("1.3.6", "10.0.19045")) for k, v in got)


def test_public_only_also_covers_url_hosts():
    got = kinds(ie.extract("http://10.0.0.5/a and http://203.0.113.9/b and 192.168.1.1", public_only=True))
    assert not any(k in ("ipv4", "url") for k, _ in got)  # private and documentation ranges dropped


def test_exclude_drops_parent_domains():
    got = kinds(ie.extract("https://cdn.example.org/a and mail.example.org and other.example.net",
                           exclude=["example.org"]))
    assert got == {("domain", "other.example.net")}


def test_quotes_and_backticks_do_not_stick_to_urls():
    got = kinds(ie.extract("see `https://a.example.com/x` and “https://b.example.com/y”"))
    assert ("url", "https://a.example.com/x") in got and ("url", "https://b.example.com/y") in got


def test_bracketed_host_does_not_crash_or_emit_a_broken_url():
    got = ie.extract("http://[2001:db8::1]/path and http://[redacted]/x")
    assert [i for i in got if i["type"] == "url"] == []


def test_progids_and_namespaces_are_not_domains():
    ps = 'New-Object -ComObject WScript.Shell; [System.Net.WebClient]::new(); $s = New-Object -ComObject ADODB.Stream'
    assert [i for i in ie.extract(ps) if i["type"] == "domain"] == []


def test_tld_file_accepts_tlds_that_look_like_extensions():
    got = kinds(ie.extract("lure hosted at invoice.example.zip", tlds={"zip", "com"}))
    assert ("domain", "invoice.example.zip") in got
    assert ("domain", "invoice.example.zip") not in kinds(ie.extract("lure hosted at invoice.example.zip"))


def test_replacement_character_does_not_stick_to_urls():
    got = kinds(ie.extract("see �https://a.example.com/x� here"))
    assert ("url", "https://a.example.com/x") in got


def test_url_normalised_once():
    got = [i for i in ie.extract("HXXPS://CDN.Example.COM/A and https://cdn.example.com/A") if i["type"] == "url"]
    assert [i["value"] for i in got] == ["https://cdn.example.com/A"]


def test_defang():
    assert ie.defang("url", "https://cdn.example.com/a.b") == "hxxps://cdn[.]example[.]com/a.b"
    assert ie.defang("domain", "update.example.net") == "update[.]example[.]net"
    assert ie.defang("sha256", EMPTY_SHA256) == EMPTY_SHA256


def test_stix_bundle():
    ts = datetime(2026, 10, 1, tzinfo=timezone.utc)
    b = ie.to_stix(ie.extract(REPORT), timestamp=ts, tlp="amber", valid_days=30, confidence=70)
    by_type = {}
    for o in b["objects"]:
        by_type.setdefault(o["type"], []).append(o)
    patterns = {o["pattern"] for o in by_type["indicator"]}
    assert "[domain-name:value = 'update.example.net']" in patterns
    assert f"[file:hashes.'SHA-256' = '{EMPTY_SHA256}']" in patterns
    assert "[ipv4-addr:value = '203.0.113.20']" in patterns
    ind = by_type["indicator"][0]
    assert ind["valid_until"] == "2026-10-31T00:00:00.000Z" and ind["confidence"] == 70
    assert ind["object_marking_refs"] == [ie.TLP["amber"]]
    assert uuid.UUID(ind["id"].split("--")[1]).version == 4
    assert by_type["marking-definition"][0]["definition"] == {"tlp": "amber"}
    assert by_type["vulnerability"][0]["external_references"][0]["external_id"] == "CVE-2026-1731"
    assert "attack-pattern" not in by_type
    json.dumps(b)


def test_stix_rejects_naive_timestamp_and_omits_empty_objects():
    with pytest.raises(ValueError):
        ie.to_stix([], timestamp=datetime(2026, 10, 1))
    assert "objects" not in ie.to_stix(ie.extract("only T1059 here"))


def test_cli_json_csv_stix(tmp_path, capsys):
    src = tmp_path / "report.txt"
    src.write_text(REPORT, encoding="utf-16")             # PowerShell 5.1's default file encoding
    out = tmp_path / "iocs.json"
    ie.main([str(src), "--format", "json", "--stix", str(out), "--tlp", "green"])
    printed = json.loads(capsys.readouterr().out)
    assert any(i["defanged"] == "update[.]example[.]net" for i in printed)
    assert json.loads(out.read_text(encoding="utf-8"))["type"] == "bundle"
    ie.main([str(src), "--format", "csv"])
    csv_out = capsys.readouterr().out
    assert csv_out.startswith("type,value,defanged\n") and "\r" not in csv_out


def test_cli_rejects_non_positive_valid_days(tmp_path):
    src = tmp_path / "r.txt"
    src.write_text("x", encoding="utf-8")
    with pytest.raises(SystemExit):
        ie.main([str(src), "--valid-days", "0"])
