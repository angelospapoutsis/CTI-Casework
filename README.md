# CTI casework

How I work threat intelligence problems, in the open: general playbooks, a short framework primer, cases
worked from public sources, and small tools. By
[Angelos Papoutsis](https://github.com/angelospapoutsis).

## Playbooks

How a case moves through the intelligence lifecycle, and what each team gets out of it.

| Playbook | What it covers |
|---|---|
| [Phishing](playbooks/phishing.md) | From one reported email to a closed case: triage, scope, identity checks, who gets what |
| [Malware](playbooks/malware.md) | From an alert or a sample to detections and a decision: safe triage, sandboxing, hunting, who gets what |
| [Intelligence requirements](playbooks/intelligence-requirements.md) | Building requirements with a client or stakeholders, with example PIRs and maturity assessments |

## Notes

| Note | What it covers |
|---|---|
| [Threat actor types and frameworks](notes/frameworks-and-actors.md) | Actor types, intelligence levels, Cyber Kill Chain, MITRE ATT&CK, Diamond Model, Pyramid of Pain, and one alert worked through all of them |

## Cases

| Case | What is in it |
|---|---|
| [NotPetya, worked step by step](cases/2017-06-notpetya/) (June 2017) | The whole lifecycle on one well-known attack: the first-day questions, the sources, a real run of the procedure that turns the text into a STIX bundle and checks it in seven stages, what its evaluators and its ATT&CK mapping got right and wrong, hunts in plain words, and who gets what |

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

Code under the MIT licence. The case studies credit their sources; the underlying research and indicators
belong to the organisations that published them.
