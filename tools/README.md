# Tools

Two small command-line tools, standard library only (Python 3.9+). Tests: `python -m pytest` from the
repository root.

## `ioc_extract.py`: indicators out of a report

Reads a threat report (file or stdin), refangs what it finds (`hxxp`, `[.]`, `(.)`), and lists URLs,
domains, IPv4 addresses, MD5/SHA-1/SHA-256 hashes, CVE IDs and ATT&CK technique IDs, defanged for
sharing. File names such as `wtsapi32.dll` are not mistaken for domains, and a URL's host is listed as
a domain too. Code in a report (`window.location.href`, `WScript.Shell`) is the usual source of false
domains: a candidate is kept only if its last label is two letters, a common generic TLD or `onion`, and
it does not look like code. It is a heuristic, so expect some false positives in code listings. For
fuller coverage pass the IANA list with `--tld-file`, which also accepts TLDs such as `.zip` that are
otherwise read as file extensions. IPv4 only.

```bash
python tools/ioc_extract.py report.txt
python tools/ioc_extract.py report.txt --format csv --public-only --exclude allowlist.txt
python tools/ioc_extract.py report.txt --stix iocs.json --tlp amber --valid-days 30 --confidence 70
```

`--stix` writes a STIX 2.1 bundle: one `indicator` per network or hash IOC (with `valid_until` when
`--valid-days` is given, because indicators go stale) and one `vulnerability` per CVE, with random
UUIDv4 identifiers as STIX 2.1 recommends.

## `attack_audit.py`: check ATT&CK mappings before you trust them

For each mapping (a technique ID plus the sentence that supports it) it checks that the ID exists in the
ATT&CK catalogue you pin, whether it is revoked (following the chain to the current replacement) or
deprecated, whether a sub-technique's variant is actually named in the evidence, and whether the
evidence, at least three words, appears word for word in the source report. A failed or unrunnable
check caps the confidence; nothing raises it. With `--bundle`, the evidence is each attack-pattern's
description, which is usually a paraphrase; for a quote check, give `--mappings` with the cited sentences.

```bash
python tools/attack_audit.py --catalogue enterprise-attack.json --download
python tools/attack_audit.py --catalogue enterprise-attack.json --mappings mappings.csv --source report.txt
python tools/attack_audit.py --catalogue enterprise-attack.json --bundle bundle.json --source report.txt --navigator layer.json
```

What it cannot do: tell you that a valid ID with a real quote is the wrong technique. In the
[NotPetya case](../cases/2017-06-notpetya/), run in `--mappings` mode on the eleven techniques a model mapped,
it flagged the three sub-techniques that went beyond their sentence, and rated High an exploit that spread
the malware inside the network mapped as Exploit Public-Facing Application. That call still needs an analyst.
