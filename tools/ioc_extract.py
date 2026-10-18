#!/usr/bin/env python3
"""Pull indicators out of a threat report: refang them for matching, defang them for sharing,
and optionally write them as a STIX 2.1 bundle.

    python tools/ioc_extract.py report.txt                     # table, defanged
    python tools/ioc_extract.py report.txt --format json
    python tools/ioc_extract.py report.txt --stix iocs.json --tlp amber --valid-days 30
    type report.txt | python tools/ioc_extract.py -

Extracts URLs, domains, IPv4 addresses, MD5/SHA-1/SHA-256 hashes, CVE IDs and ATT&CK technique
IDs. Standard library only.

Domains are the hard part: code in a report (`window.location.href`) looks like a domain too. A
candidate is kept only if its last label is two letters, a common generic TLD, or "onion", it does not
start with a COM ProgID or .NET namespace (WScript, System), and no label is camelCase or followed by
"(". This is a heuristic: expect some false positives in code listings, and real domains written in
mixed case are dropped. For fuller coverage pass the IANA list with --tld-file
(https://data.iana.org/TLD/tlds-alpha-by-domain.txt); it then also accepts TLDs such as .zip that are
otherwise read as file extensions.
"""
import argparse
import csv
import ipaddress
import json
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, urlunsplit

# Last labels that are file extensions far more often than TLDs in a report ("wtsapi32.dll").
FILE_EXT = {"exe", "dll", "msi", "ps1", "psm1", "js", "jse", "vbs", "vbe", "hta", "bat", "cmd", "lnk",
            "scr", "sys", "cpl", "ocx", "wsf", "jar", "zip", "rar", "7z", "gz", "cab", "iso", "img", "vhd",
            "vhdx", "one", "chm", "xll", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "rtf", "csv", "pdf",
            "txt", "log", "json", "xml", "html", "htm", "php", "asp", "aspx", "jsp", "md", "py", "png",
            "jpg", "gif", "dat", "tmp", "ini", "cfg", "bin"}

# COM ProgIDs and .NET namespaces in script listings look like domains under real TLDs.
PROGID_PREFIXES = {"wscript", "adodb", "scripting", "msxml2", "system"}

# Generic TLDs common in threat reporting. Two-letter country codes are accepted as a class.
COMMON_GTLDS = set("""
com net org edu gov mil int info biz name pro mobi asia tel travel jobs xxx onion
xyz top online site shop store club live app dev tech space website cloud click link work today world
life email support services agency digital network solutions host buzz monster rest bar cyou vip win
bid loan download stream review racing date trade party science men cam icu fun art blog page news
media group company center zone city one global ltd team tools systems software security bank finance
capital money pay cash best cool guru ninja rocks lol fyi gdn sbs cfd quest lat bond beauty autos
boats homes yachts mom baby ink design studio photo pics video games casino bet poker social chat
events tickets health care law legal tax insurance energy farm house land estate tours plus run fit
""".split())

PATTERNS = [
    ("url", re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\]\)`“”‘’�]+", re.I)),
    ("sha256", re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])", re.I)),
    ("sha1", re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", re.I)),
    ("md5", re.compile(r"(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])", re.I)),
    ("ipv4", re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")),
    ("domain", re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(xn--[a-z0-9-]+|[a-z]{2,24})\b", re.I)),
    ("cve", re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)),
    ("attack", re.compile(r"\bT\d{4}(?:\.\d{3})?\b")),
]
INSIDE_URL_SKIPPED = {"domain", "ipv4"}   # a URL's host is added from the URL itself

# STIX 2.1 predefined TLP 1.0 marking definitions (STIX 2.1 specification, section 7.2.1.4)
TLP = {
    "white": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}


def refang(text):
    """Undo the usual defanging so the patterns can match."""
    text = re.sub(r"\bhxxp", "http", text, flags=re.I)
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", text, flags=re.I)
    return text.replace("[:]", ":").replace("[/]", "/")


def defang(kind, value):
    if kind == "url":
        value = re.sub(r"^http", "hxxp", value, flags=re.I)
        try:
            netloc = urlsplit(value).netloc
        except ValueError:        # malformed host: defang every dot rather than fail
            return value.replace(".", "[.]")
        return value.replace(netloc, netloc.replace(".", "[.]"), 1)
    if kind in ("domain", "ipv4"):
        return value.replace(".", "[.]")
    return value


def read_text(path):
    """A file or stdin, as bytes first, so UTF-16 (PowerShell's default) and BOMs are handled."""
    data = sys.stdin.buffer.read() if path == "-" else open(path, "rb").read()
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16")
    return data.decode("utf-8-sig", errors="replace")


def _ip(value):
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        return None


def _normalise_url(value):
    try:
        p = urlsplit(value)
        host = (p.hostname or "").lower()
        netloc = p.netloc.lower() if "@" not in p.netloc else p.netloc
        return urlunsplit((p.scheme.lower(), netloc, p.path, p.query, p.fragment)), host
    except ValueError:            # e.g. a bracketed host the regex cut short
        return value, ""


def _looks_like_domain(text, m, tlds):
    tld = m.group(1).lower()
    if m.group(0).split(".")[0].lower() in PROGID_PREFIXES:
        return False              # WScript.Shell, System.Net, ADODB.Stream
    if tlds is not None:          # the IANA list decides; .zip and .one are real TLDs
        if tld not in tlds:
            return False
    elif tld in FILE_EXT or not (len(tld) == 2 or tld in COMMON_GTLDS or tld.startswith("xn--")):
        return False
    if any(re.search(r"[a-z][A-Z]", label) for label in m.group(0).split(".")):
        return False              # camelCase: getElementById, cssText
    return not text[m.end():m.end() + 1] == "("   # a method call, not a host


def extract(text, public_only=False, exclude=(), tlds=None):
    """Return [{"type", "value", "defanged"}], deduplicated, grouped by type, each type in order of
    first appearance. exclude drops a value, and for URLs and domains any host under it."""
    text = refang(text)
    found, seen = [], set()
    exclude = {e.lower() for e in exclude}

    def excluded(value, host=""):
        if value.lower() in exclude:
            return True
        labels = host.split(".") if host else []
        return any(".".join(labels[i:]) in exclude for i in range(len(labels)))

    def add(kind, value):
        if (kind, value) in seen:
            return
        seen.add((kind, value))
        found.append({"type": kind, "value": value, "defanged": defang(kind, value)})

    url_spans = []
    for kind, rx in PATTERNS:
        for m in rx.finditer(text):
            if kind in INSIDE_URL_SKIPPED and any(a <= m.start() < b for a, b in url_spans):
                continue
            value = m.group(0)
            if kind == "url":
                value = value.rstrip(".,;:!?")
                url_spans.append((m.start(), m.start() + len(value)))
                value, host = _normalise_url(value)
                ip = _ip(host)
                if not host or (ip and public_only and not ip.is_global) or excluded(value, host):
                    continue
                add("url", value)
                if ip:
                    add("ipv4", host)
                elif host:
                    add("domain", host)
            elif kind == "ipv4":
                ip = _ip(value)
                if ip and not (public_only and not ip.is_global) and not excluded(value):
                    add("ipv4", value)
            elif kind == "domain":
                if _looks_like_domain(text, m, tlds) and not excluded(value, value.lower()):
                    add("domain", value.lower())
            elif kind == "cve":
                if not excluded(value):
                    add("cve", value.upper())
            elif kind == "attack":
                if not excluded(value):
                    add("attack", value)
            elif not excluded(value):
                add(kind, value.lower())
    return found


def _stix_string(value):
    return value.replace("\\", "\\\\").replace("'", "\\'")


PATTERN_OF = {
    "domain": "[domain-name:value = '{}']",
    "ipv4": "[ipv4-addr:value = '{}']",
    "url": "[url:value = '{}']",
    "md5": "[file:hashes.MD5 = '{}']",
    "sha1": "[file:hashes.'SHA-1' = '{}']",
    "sha256": "[file:hashes.'SHA-256' = '{}']",
}


def to_stix(iocs, timestamp=None, tlp=None, valid_days=None, confidence=None):
    """STIX 2.1 bundle: one indicator per network or hash IOC, one vulnerability per CVE.
    ATT&CK IDs are left out: an attack-pattern needs the technique's name, which this tool
    does not look up. Object IDs are random (UUIDv4), as STIX 2.1 recommends for new objects."""
    if timestamp is not None and timestamp.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    now = (timestamp or datetime.now(timezone.utc)).astimezone(timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    ts = now.strftime(fmt)
    objects = []
    for i in iocs:
        if i["type"] in PATTERN_OF:
            obj = {"type": "indicator", "spec_version": "2.1", "id": f"indicator--{uuid.uuid4()}",
                   "created": ts, "modified": ts, "name": f"{i['type']}: {i['defanged']}",
                   "pattern": PATTERN_OF[i["type"]].format(_stix_string(i["value"])),
                   "pattern_type": "stix", "pattern_version": "2.1", "valid_from": ts}
            if valid_days:
                obj["valid_until"] = (now + timedelta(days=valid_days)).strftime(fmt)
            if confidence is not None:
                obj["confidence"] = confidence
        elif i["type"] == "cve":
            obj = {"type": "vulnerability", "spec_version": "2.1", "id": f"vulnerability--{uuid.uuid4()}",
                   "created": ts, "modified": ts, "name": i["value"],
                   "external_references": [{"source_name": "cve", "external_id": i["value"]}]}
        else:
            continue
        if tlp:
            obj["object_marking_refs"] = [TLP[tlp]]
        objects.append(obj)
    if objects and tlp:
        objects.insert(0, {"type": "marking-definition", "spec_version": "2.1", "id": TLP[tlp],
                           "created": "2017-01-20T00:00:00.000Z", "definition_type": "tlp",
                           "name": f"TLP:{tlp.upper()}", "definition": {"tlp": tlp}})
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}"}
    if objects:                    # STIX 2.1: if present, objects must not be empty
        bundle["objects"] = objects
    return bundle


def _positive(value):
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return n


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("input", help="report file, or - for stdin")
    ap.add_argument("--format", choices=("table", "json", "csv"), default="table")
    ap.add_argument("--stix", metavar="PATH", help="also write a STIX 2.1 bundle here")
    ap.add_argument("--tlp", choices=sorted(TLP), help="TLP marking for the STIX objects")
    ap.add_argument("--valid-days", type=_positive, help="set valid_until this many days after valid_from")
    ap.add_argument("--confidence", type=int, choices=range(0, 101), metavar="0-100")
    ap.add_argument("--public-only", action="store_true", help="drop private and reserved IPv4 addresses")
    ap.add_argument("--exclude", metavar="FILE", help="file of values or parent domains to drop, one per line")
    ap.add_argument("--tld-file", metavar="FILE", help="IANA TLD list; replaces the built-in TLD check")
    a = ap.parse_args(argv)

    exclude, tlds = [], None
    if a.exclude:
        exclude = [l.strip() for l in open(a.exclude, encoding="utf-8-sig")
                   if l.strip() and not l.strip().startswith("#")]
    if a.tld_file:
        tlds = {l.strip().lower() for l in open(a.tld_file, encoding="utf-8-sig")
                if l.strip() and not l.startswith("#")}
    iocs = extract(read_text(a.input), public_only=a.public_only, exclude=exclude, tlds=tlds)

    if a.format == "json":
        print(json.dumps(iocs, indent=2))
    elif a.format == "csv":
        w = csv.DictWriter(sys.stdout, fieldnames=["type", "value", "defanged"], lineterminator="\n")
        w.writeheader()
        w.writerows(iocs)
    else:
        for i in iocs:
            print(f"{i['type']:<8} {i['defanged']}")
        print(f"\n{len(iocs)} indicators", file=sys.stderr)

    if a.stix:
        bundle = to_stix(iocs, tlp=a.tlp, valid_days=a.valid_days, confidence=a.confidence)
        if "objects" not in bundle:
            print("no network or hash indicators or CVEs: STIX bundle not written", file=sys.stderr)
            return
        with open(a.stix, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2)
        print(f"STIX bundle: {len(bundle['objects'])} objects -> {a.stix}", file=sys.stderr)


if __name__ == "__main__":
    main()
