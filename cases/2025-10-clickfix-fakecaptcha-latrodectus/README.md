# ClickFix-style FakeCaptcha delivering Latrodectus (Lunar Spider, 2025)

A case study built from public reporting: the attack chain, its ATT&CK mapping, two Microsoft Defender
hunts in [`hunts/`](hunts/) that add to the source report's own queries, what I would do in the first
day, and what happened when I gave the same chain to my LLM pipeline and compared its ATT&CK mapping
with the source report's.

**Source report:** NVISO Labs (Efstratios Lontzetidis, Efthymios Kelesmitos, Christos Giampoulakis),
*Lunar Spider Expands their Web via FakeCaptcha*, 1 October 2025,
<https://blog.nviso.eu/2025/10/01/lunar-spider-expands-their-web-via-fakecaptcha/>.
The research, the ATT&CK table and the indicators come from that report; the analysis, the hunts and the
pipeline comparison here are mine.

## TL;DR

- **Who:** Lunar Spider (also Gold SwathMore), Russian-speaking and financially motivated. Operated
  IcedID as a malware-as-a-service from 2019; since Operation Endgame dismantled IcedID's infrastructure
  (May 2024) it has continued with its successor, Latrodectus. Earlier reporting has it handing its
  access to ransomware operators.
- **Where:** according to the report, active in Europe, "especially in Germany, with emphasis on the
  financial sector". This campaign has been active since at least March 2025.
- **How:** compromised websites serve a fake CAPTCHA that tells the visitor to paste a command into the
  Windows Run dialog. The command runs cmd, which uses curl to fetch PowerShell code and pipes it into
  PowerShell. That installs an MSI silently, and the MSI side-loads Latrodectus V2 through a signed Intel
  binary.
- **What to hunt:** the paste chain and the discovery burst (behaviour), plus the Intel binary and its
  DLL (high-fidelity artefacts for this campaign), not the domains.
- **What my pipeline got wrong:** it matched 5 of the report's 20 techniques exactly, and it attached
  one file's hash to two other files. Both errors would have produced false confidence downstream.

## The chain

1. **Infrastructure:** legitimate websites are compromised through CORS weaknesses and injected with
   JavaScript that overlays a fake CAPTCHA.
2. **User execution:** the CAPTCHA tells the visitor to open the Run dialog and paste a command the page
   has already put on the clipboard. This is ClickFix-style social engineering, ATT&CK T1204.004
   *Malicious Copy and Paste*.
3. **Execution:** the pasted command runs `cmd /c curl … | powershell`: cmd fetches PowerShell code with
   curl and pipes it into PowerShell, which downloads an MSI and installs it silently (`msiexec /qn`).
4. **Persistence and evasion:** the MSI drops a legitimately signed Intel binary, `igfxSDK.exe`, next
   to a malicious `wtsapi32.dll`, and registers the binary under a Run key. The binary loads the DLL
   from its own folder: DLL search-order hijacking. The DLLs were signed with certificates that were
   later revoked.
5. **Latrodectus V2:** its configuration, extracted in a sandbox by the report's authors, holds two C2
   URLs (one a fallback), an RC4 key for the traffic, and the enumeration commands it runs: domain
   trusts, groups, security software, network configuration, system information and network shares.

The report's own caveat matters for anyone acting on this: there is no telemetry after Latrodectus
executes. The C2 and discovery details come from the sample's configuration, and the hand-off to
ransomware operators from earlier reporting on the actor.

## ATT&CK mapping (the report's 20 techniques, described in my words)

| Tactic | Technique | What happens |
|---|---|---|
| Resource development | T1584.006 Compromise Infrastructure: Web Services | Legitimate sites taken over through CORS weaknesses |
| Initial access | T1189 Drive-by Compromise | Victims are reached by browsing a compromised site |
| Execution | T1204.004 User Execution: Malicious Copy and Paste | The fake CAPTCHA gets the user to paste and run the command |
| Execution | T1059.007 JavaScript, T1059.001 PowerShell, T1059.003 Windows Command Shell | Injected JS; the PowerShell stage; cmd runs the curl-to-PowerShell stage and discovery commands |
| Execution | T1047 Windows Management Instrumentation | WMIC used for enumeration |
| Persistence | T1547.001 Registry Run Keys | The Intel binary registered under a Run key |
| Defence evasion | T1574.001 Hijack Execution Flow: DLL | igfxSDK.exe loads wtsapi32.dll from its own folder |
| Defence evasion | T1553.002 Code Signing | Signed DLLs, certificates later revoked |
| Discovery | T1482, T1069, T1518.001, T1016, T1082, T1135 | Domain trusts, groups, security software, network configuration, system information, shares |
| Command and control | T1105, T1071.001, T1008, T1573.001 | The MSI and DLL downloads; HTTPS; a fallback C2; RC4-encrypted traffic |

## How I would act on it

Worked as if the report had landed on the CTI desk of a bank in Germany. **Done** means I did it on this
public case; **would do** means what I would do in a real environment. The bank and its intelligence
requirements are assumed, not real. The general procedure behind this table is in the
[malware playbook](../../playbooks/malware.md).

| When | Action | The call, and why | |
|---|---|---|---|
| First hour | Check the report against the intelligence requirements: actor, sector, country, technique | Germany, the financial sector, live since March 2025: act today, not in next week's report | Done, against assumed requirements |
| First hours | Block the published payload and C2 domains with an expiry date; search 30 days of DNS and proxy logs for past contact | Worth doing, but a stopgap: domains are the cheapest thing for an actor to replace. Past contact goes straight to incident response | Would do |
| Day 1 | Hunt: the report's own queries as published, plus the two in [`hunts/`](hunts/) that it does not have | A hit on the Intel binary or the DLL: isolate and hand over. The discovery burst alone is checked against admin accounts first | Queries written; not yet run against live telemetry |
| Day 1 | Check machine-made intelligence before it reaches a blocklist or a coverage report | See the next section: both errors would have produced false confidence | Done |
| Day 2 | One page for the CISO, exposed or not; share what we saw with the sector at the right TLP | "No evidence found" is only said with the telemetry it rests on | Would do |
| Week 1 | Turn the hunts into tuned detections; track the infrastructure with the report's URLScan queries (they need a URLScan Pro subscription); replay the chain in a purple-team exercise | Measure whether the chain is detected rather than assume it | Would do |

## Comparing my pipeline's mapping with the report's ATT&CK table

I maintain an LLM pipeline (a local Mistral-Small 24B model) that turns an incident report into a STIX
2.1 bundle, validates it against the STIX schemas, and maps it to ATT&CK v19. I wrote an illustrative
incident for a fictional bank that follows the reported chain, file names and behaviours, and ran it end
to end. Nothing from the report was sent: the model saw only my incident text and, for each extracted
object, about 20 candidate techniques retrieved from the ATT&CK catalogue, and it had to choose among
them. The report's table was never in the prompt. My incident simplified two things: it skipped the cmd
and curl stage, and it said "encrypted traffic" without naming RC4, so T1573.001 could not be reached
from it.

| Result | Count | Techniques |
|---|---|---|
| Found exactly | **5 / 20** | T1059.001, T1059.007, T1059.003, T1047, T1082 |
| Same family, different level | 2 / 20 | T1574 for T1574.001; T1573 for T1573.001 |
| Missed | **13 / 20** | T1584.006, T1189, T1204.004, T1547.001, T1553.002, T1482, T1069, T1518.001, T1016, T1135, T1105, T1071.001, T1008 |
| Extra, not in the report's table | 5 | T1001.003, T1218.007, T1556, T1659, T1674 |

All five exact matches are techniques whose names appear in my incident text. The Run key was named
there too, and was still missed.

**Why it missed them.** Extraction produced nine attack-pattern objects, and each miss traces to one of
four causes:

- **Lost before mapping, 7.** The Run key and the code signing never became objects (T1547.001,
  T1553.002). The five discovery targets were summarised as "gather information about the system", so
  the candidates retrieved for that object did not offer them, and the prompt's cap of three techniques
  per object was already reached (T1482, T1069, T1518.001, T1016, T1135).
- **In an object, but not mapped, 3.** The PowerShell object says it downloads the MSI (T1105), and the
  C2 object says HTTPS and two rotating domains (T1071.001, T1008). The mapper gave the PowerShell object
  one technique and the C2 object two (parents are added by rule), but not these.
- **Confident wrong picks, 2.** The paste-and-run step became T1674 *Input Injection* instead of
  T1204.004 *Malicious Copy and Paste*, the technique ATT&CK added in 2025 for exactly this pattern. The
  CORS abuse became T1556 *Modify Authentication Process* instead of T1584.006, although nothing was
  modified.
- **Right ID on the wrong evidence, 1.** T1189 *Drive-by Compromise* was proposed citing the CORS
  sentence, and the pipeline's second-opinion check rejected that pairing. On that evidence the check
  was right: the fix is choosing the sentence where the user visits the site.

**An error no schema check catches.** The incident text gives a SHA-256 for the MSI package only. The
generated bundle attached that hash to both `igfxSDK.exe` and `wtsapi32.dll`, and recorded no hash for
the MSI itself. The hash field was well-formed, so the schema check passed it. Used for a hash sweep or
a blocklist, it would label the MSI's hash as the EXE and the DLL and miss the real EXE and DLL entirely.

**What the audit caught, and what it did not.** I ran [`tools/attack_audit.py`](../../tools/attack_audit.py)
in `--mappings` mode on the 16 accepted mappings, each with the sentence the pipeline cited, against
ATT&CK v19 (858 technique entries, 697 of them current). The 16 are 12 techniques, 3 parents added by
rule, and one technique counted under two tactics. Every ID was valid and current, all 16 cited
sentences were found word for word in the incident, and two sub-techniques were flagged as over-reach:
T1001.003, and T1059.007, which the report maps too but which the pipeline cited on the iframe sentence
rather than the one about JavaScript. The audit rated the two wrong picks, T1674 and T1556, **High**,
because their quotes were real and their IDs valid. A valid ID with a real quote can still be the wrong
technique. Only the comparison with an analyst's table showed that.

**What I would change.** Keep every distinct behaviour as its own object during extraction (the Run
key, the code signing, each discovery command), lift the cap of three techniques per object so the
mapper can assign every technique a sentence supports, choose the cited sentence more carefully, and
give the mapper the 2025 additions to ATT&CK explicitly.

## A SOC question this case answers

*A SIEM alert fires for PowerShell, T1059.001. Where is it on the Kill Chain, and how does it map onto
the Diamond Model?* My answer is in the [SOC briefing](soc-briefing.md); the frameworks themselves are
in [the notes](../../notes/frameworks-and-actors.md).

## Credits

NVISO Labs (Efstratios Lontzetidis, Efthymios Kelesmitos, Christos Giampoulakis) for the research, the
ATT&CK table, the indicators, and the KQL and URLScan hunting queries in the source report. Manuel
Arrieta, whose RunMRU analysis the report credits. MITRE ATT&CK®, a registered trademark of The MITRE
Corporation.
