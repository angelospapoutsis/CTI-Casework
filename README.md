# CTI casework

Case studies, hunting queries and small tools I build from public threat reporting, by
[Angelos Papoutsis](https://github.com/angelospapoutsis). Each case takes public reporting, maps it to
MITRE ATT&CK, turns it into hunts, and says what I would actually do with it.

## Cases

| Case | What is in it |
|---|---|
| [Lunar Spider's FakeCaptcha chain](cases/2025-10-lunar-spider-fakecaptcha/) (NVISO, October 2025) | ATT&CK mapping, five Defender KQL hunts, a first-day action plan, a 10-minute SOC briefing, and my LLM pipeline's mapping compared with NVISO's published ATT&CK table |

## Tools

| Tool | What it does |
|---|---|
| [`tools/ioc_extract.py`](tools/) | Pulls indicators out of a report, refangs and defangs them, writes STIX 2.1 indicators with TLP and an expiry |
| [`tools/attack_audit.py`](tools/) | Checks ATT&CK mappings against the official catalogue: valid, revoked, deprecated, sub-technique over-reach, quote really in the source |

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

Tests use reserved documentation values (RFC 2606 domains, RFC 5737 and RFC 1918 addresses), the
empty-file hashes, a CVE ID only as a format example, and one name under the real .zip TLD to test TLD
handling, never real indicators. Real indicators stay in the original reporting, linked from each case.

## Licence

Code under the MIT licence. The analyses credit their sources; the underlying research and indicators
belong to the organisations that published them.
