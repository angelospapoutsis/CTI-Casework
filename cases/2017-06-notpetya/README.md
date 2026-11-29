# NotPetya (June 2017), worked step by step

A well-known attack worked through the intelligence lifecycle with the procedure I use. Steps 3 and 4 come
from a real run of that procedure on the incident text: what the model wrote, what each check and each
evaluator decided, and what I changed afterwards, with the reason for each change. The facts come from
public government sources, listed at the end; the analysis, the corrections, the hunts and the walkthrough
are mine. There is no code in this case: every step is described by what it does and what it produced here.

The input text, written in my words from the first public alert, is in [incident.md](incident.md).

## TL;DR

- **What happened:** on 27 June 2017 a malware later called NotPetya came in through a backdoor in M.E.Doc,
  Ukrainian tax accounting software, stole credentials, spread inside networks with them and with two SMBv1
  exploits, and made machines unusable by encrypting the disk's boot structures and the files.
- **What it was:** a destructive attack presented as ransomware. Paying could not bring the files back.
- **Who:** nobody said on day one. In February 2018 the UK and the US governments attributed it to the
  Russian military; in October 2020 the US Department of Justice charged six officers of GRU Unit 74455.
- **What the run showed:** the fixed checks repaired every format error, and the evaluators removed the one
  value the text does not support, a financial motive. They let through readings the text does not give or
  contradicts, such as a criminal actor, and the ATT&CK mapping matched my own call on two of the seven
  behaviours. Each correction is listed below with its reason.
- **What to do first:** find every machine that runs M.E.Doc or can be reached from one, then close the
  paths it spreads on: shared administrator credentials, remote WMI and PsExec, unpatched SMBv1.

## The steps at a glance

| Step | Question it answers | What it produced in this case |
|---|---|---|
| 1. Direction | What do the decision makers need to know, and by when? | Four questions for the first day, ranked |
| 2. Collection | Where do the answers come from, and how far can I trust them? | Five public sources, dated and graded, and the internal data to check |
| 3. Processing | How does the text become structured, checked intelligence? | A STIX 2.1 bundle from a real run, through seven stages and two evaluators, then my corrections |
| 4. Analysis | What does it mean for us? | The run's ATT&CK mapping with its second opinion, an audit and my corrections; Kill Chain, Diamond Model, assessment |
| 5. Action | What do we do today? | Five hunts in plain words, the mitigations, a first-day plan |
| 6. Dissemination | Who gets what? | One product per team |
| 7. Feedback | Did it change anything? | What to measure afterwards |

## 1. Direction

Worked as if it were the morning of 28 June 2017 at a European logistics company with an office in Ukraine
that files its taxes with M.E.Doc. The company and its requirements are assumed, not real.

| Rank | Question | Who asks | The decision it changes |
|---|---|---|---|
| 1 | Do we run M.E.Doc anywhere, and what can those machines reach? | CISO, IT operations | Isolate the Ukrainian office network now or not |
| 2 | Can it spread from there to the rest of our network? | IT operations, SOC | Which paths to close today |
| 3 | If it reaches a machine, can we recover it? | CISO, business continuity | Restore from backups, rebuild, or pay |
| 4 | Who is behind it? | Leadership, legal | Nothing on day one; it matters later |

Attribution is last on purpose: it changes none of the first day's decisions, and the first day is when
the damage is done.

## 2. Collection

| Source | What it gives | Date | How I grade it |
|---|---|---|---|
| US-CERT alert TA17-181A | The chain: delivery, credential theft, spread, impact; the mitigations | 1 July 2017, revised 15 February 2018 | Official, technical, first-hand analysis. The basis of the incident text |
| Microsoft update MS17-010 | The SMBv1 flaws the two exploits use, and the fix | 14 March 2017 | Vendor, authoritative for the fix |
| UK government statement | Attribution, purpose, primary targets | 15 February 2018 | Official political attribution, based on the NCSC's assessment |
| White House statement | Attribution | 15 February 2018 | Official political attribution |
| US Department of Justice | Charges against six named GRU officers; losses | 19 October 2020 | Legal allegations, not a conviction |

Inside the company: the software inventory (who runs M.E.Doc), the patch state for MS17-010, the EDR and
authentication logs, the firewall rules between workstations, and when the backups were last tested.

What was known when matters. On day one there were first notices of infections; the alert that described
the chain came on 1 July, the attribution eight months later. A product written on day one that names an
actor is guessing.

## 3. Processing: the procedure, run on the text

### What the procedure does

A language model reads the incident text and writes a STIX 2.1 bundle: the actor, the malware, the tools,
the behaviours, the vulnerability and the links between them. A model's draft is never trusted as it is, so
seven stages check and repair it before anything is mapped or shared. Four of the stages are fixed rules
with no model in them. In one, the model corrects its own draft against the errors found. Two are
evaluators: the same model, with the text in front of it, is asked one narrow question at a time, about one
value or one link, and fixed rules decide from its answer what stays. The code is not public; what follows
is what each stage does and what it did on this text.

### The run

| | |
|---|---|
| Input | The incident text, 216 words |
| Model | Mistral Small 3.2 24B Instruct, quantised, on one GPU of a local server. The text was not sent to any outside service |
| Time | 72 minutes for the whole run, from the draft through the mapping to the format conversions |
| Status | ok: every evaluator call answered, and no stage had to fall back |
| Not tuned | The instructions and the three worked examples the model is given were written for another sector, EV charging over 5G networks, and were not changed for this case |

### The draft

| Object | What the draft holds |
|---|---|
| Threat actor *NotPetya Actors* | type cyber-criminal, sophistication advanced, motivation financial gain |
| Malware *NotPetya* | type ransomware, not a family |
| Seven behaviours (attack patterns) | M.E.Doc backdoor exploitation; Windows credential theft; lateral movement with WMIC/PsExec; the two SMBv1 exploits; master boot record modification; file encryption with an AES key; ransom note display |
| Four pieces of software | M.E.Doc, Mimikatz, WMIC, PsExec |
| Vulnerability | MS17-010 |
| 13 links | the actor uses the malware and each of the seven behaviours; the SMBv1 behaviour "exploits" MS17-010; the malware uses Mimikatz, WMIC and PsExec, and "targets" M.E.Doc |

The draft invented nothing outside the text: no hash, no address, no CVE number, no named group. Its
mistakes are readings, not inventions, and readings are the harder kind to catch.

### The seven stages on this draft

| Stage | What it checks | What it did here |
|---|---|---|
| 1. Schema validation | Every object against the schema of its type: required fields, types, vocabularies, formats | 27 objects, all 151 required fields present. Eight invalid values: the actor type *cyber-criminal*, which is not in the vocabulary (*criminal* is), and seven identifier errors: two behaviours with invalid ids, the two links pointing at them, and three links with invalid ids of their own. Correctness 95.9% |
| 2. Model correction | The model gets back its draft, the text and the errors, and fixes only where the text supports it. Identifier errors are not sent, so that it does not start renaming objects | Changed the actor type to *criminal*. Added 13 optional values: an ATT&CK tactic on each behaviour and six on the malware, first and last seen dates (27 June 2017) on the actor and on the malware, and the role *malware author* on the actor |
| 3. Schema validation again | The same checks on the corrected bundle | Only the seven identifier errors left. Correctness 96.6% |
| 4. Field evaluator | Each value against the text: stated, inferable, or unsupported. A value found word for word counts as stated without asking; a date is checked against the dates in the text. Unsupported values are removed by fixed rules | 50 values; 9 found word for word, 4 dates matched to the text. 46 judged stated, 3 inferable (the actor type *criminal*, the sophistication *advanced*, one of the malware's tactics), 1 unsupported: the motivation *financial gain*, which was removed |
| 5. Link evaluator | Each link, shown as a sentence (source, link, target), judged as a whole. An unsupported link is deleted | All 13 judged stated; none deleted |
| 6. Required fields, enforced without the model | Every object again against its schema; invalid corrections undone; links to removed objects dropped | Repaired the five invalid ids, and the two links pointing at them followed. Nothing removed, nothing filled in, no link dropped |
| 7. Identifiers | Every object gets a fresh STIX identifier and every reference is rewritten to match | All 27 replaced. Final check: every required field present, no invalid value, correctness 100% |

### What the evaluators let through

I read the final bundle against the text, value by value, as I would before sharing it.

| In the bundle | Evaluator's verdict | What the text says | My call |
|---|---|---|---|
| Actor type *criminal* | Inferable, kept | "The malware behaves more like destructive malware than like ransomware"; nothing on who is behind it | *unknown* |
| Actor sophistication *advanced* | Inferable, kept | A backdoor in a software vendor's development environment, and two exploits | Kept: a fair inference |
| Actor role *malware author* | Stated, kept | Who used the malware, not who wrote it | Removed |
| Last seen 27 June 2017, on the actor and the malware | Stated: the date is in the text | 27 June is when it began to spread | Removed; first seen kept |
| Malware tactic *privilege escalation* | Stated, kept | "With administrator rights" is a condition, not a step that gains them | Removed |
| Malware type *ransomware* | Stated without asking: the word is in the text | The same sentence says it behaves more like destructive malware | Kept, as the text's own word; the assessment in step 4 says it was destructive |
| Link: NotPetya *targets* M.E.Doc | Stated, kept | M.E.Doc was the delivery mechanism, not the target | Removed: the M.E.Doc behaviour already says how it came in |
| Link: the SMBv1 behaviour *exploits* MS17-010 | Stated, kept | MS17-010 is the update that fixed the two flaws; the text gives no CVE | Changed to *targets*, the link STIX 2.1 lists from an attack pattern to a vulnerability (*exploits* is its link for malware). STIX allows other link types, so the schema could not object |
| Mimikatz, WMIC and PsExec as *software* objects | Valid against the schema | Tools the attacker used | Changed to *tool*, the STIX object for software an attacker uses |

**What the stages show here.** The fixed rules did all of their part: every format error was repaired, and
the final bundle is fully valid against the schema. The evaluators removed one value. They ask whether the
text supports a value, and they are the same model that wrote the draft, so they can share its readings:
*criminal* and *malware author* were the model's readings when it wrote them, and it judged them supported
when asked. The date rule checks that a date is in the text, not what the date stands for, and the
word-for-word rule matches words, not meaning. "Correctness 100%" at the end means valid against the
schema, not true. The last column above is the analyst's part, and it is why the procedure ends with an
analyst rather than with the bundle.

The checked bundle goes to the ATT&CK mapping (next step). After the mapping it is converted to a MISP
event, written to a file and not uploaded, and to an OWL ontology.

## 4. Analysis

### ATT&CK: what the procedure mapped, and what I kept

How the mapping step works:

1. Each behaviour of the checked bundle is mapped on its own.
2. It is first restated in ATT&CK's own terms. Here *Lateral Movement with WMIC/PsExec* became "Adversaries
   may use legitimate remote administration tools to execute code on remote systems."
3. Candidate techniques are retrieved from the pinned ATT&CK Enterprise catalogue, version 19: 22 to 28 for
   each behaviour here. The model chooses among them and cites the sentence of the text that supports each
   choice.
4. Fixed checks: the ID exists in that version, the tactic belongs to the technique, and the sentence is in
   the text word for word. A sub-technique whose sentence supports only the parent has its confidence
   lowered.
5. A second opinion: the model is given the behaviour, the technique's ATT&CK entry and the sentence, and
   keeps or refutes each choice. A refuted choice is dropped.
6. Parents are added, so that each sub-technique shows in the matrix. ATT&CK groups known to use the same
   techniques are listed as context, never as attribution, and the ATT&CK mitigations are attached.

On this text the model proposed 12 techniques, one of them twice. The fixed checks rejected none, the
second opinion refuted 3, and 9 were kept, plus 2 parents added in point 6. I then ran
[attack_audit.py](../../tools/attack_audit.py) on the 11 against the same catalogue file (858 technique
entries, 697 current) and the incident text, and compared each behaviour with ATT&CK's own entry for
NotPetya, S0368, in that catalogue.

| Behaviour | The procedure | Second opinion | Audit | ATT&CK's NotPetya entry | My call |
|---|---|---|---|---|---|
| Backdoor in M.E.Doc's development environment | T1195.003 Compromise Hardware Supply Chain; T1587.004 Exploits | Both kept | T1195.003: hardware not named, use the parent. T1587.004: High | Lists neither | T1195.002 Compromise Software Supply Chain, which the audit cannot check by name: the backdoor was in the software. "Run exploits" is what the backdoor let the attackers do, not a sign that they built exploits |
| Credential theft with Mimikatz | T1003 OS Credential Dumping | Kept | High | T1003.001 LSASS Memory | T1003, at the parent: the text does not say where the credentials are read from |
| Spread with WMIC and PsExec | Nothing kept. T1021 Remote Services and T1021.006 Windows Remote Management were proposed | Both refuted | | T1047, T1021.002, T1569.002, T1078.003 | T1078 Valid Accounts, T1047 Windows Management Instrumentation, and T1569 System Services at the parent: that PsExec runs as a service is my knowledge, not the text's. WinRM was rightly refuted; refuting the parent too left the spread with no technique. T1569.002 was among the five best candidates and was not chosen |
| The two SMBv1 exploits | T1190 Exploit Public-Facing Application | Kept | High | T1210 | T1210 Exploitation of Remote Services. The exploits carried the malware between machines inside the network; T1190 is the first way in from the internet |
| Boot record modification and reboot | T1542 Pre-OS Boot and T1542.003 Bootkit; T1543.003 Windows Service also proposed | Bootkit kept; Windows Service refuted | T1542.003: bootkit not named, use the parent | Lists neither of these, nor Disk Structure Wipe; lists T1529 | T1561.002 Disk Structure Wipe, my reading: the boot code is there to make the disk unusable, not to persist. Plus T1529 System Shutdown/Reboot for "and then reboots the system", which the procedure did not map |
| File encryption | T1486 Data Encrypted for Impact | Kept | High | T1486 | T1486 |
| Ransom note | T1565 Data Manipulation and T1565.003 Runtime Data Manipulation, low confidence | Both kept | T1565.003: not named, use the parent | Lists neither | Neither. Asking for payment in exchange for the key is part of T1486 as ATT&CK describes it |

The procedure matched my call on two of the seven behaviours, credential theft and file encryption. It gave
three the wrong technique (the backdoor, the SMBv1 exploits, the ransom note), one a technique I disagree
with (Bootkit), and left one with none (the spread with WMIC and PsExec); the reboot inside the fifth
behaviour was not mapped. Every ID was valid and every sentence was in the text word for word, so the fixed
checks had nothing to reject. The second opinion refuted three choices, two of them rightly, and kept the
wrong ones. The audit flagged the three sub-techniques that went beyond their sentence, and I rejected all
three; it rated T1190 High, because a valid ID with a real quote is all it can check. Which technique a
sentence describes is still the analyst's call.

**Groups, as context.** The procedure listed 13 ATT&CK groups: 10 that use several of its techniques, and 3
found by text similarity. Sandworm Team is on the list for two techniques, one of them the wrong T1190;
APT28 is on it for three, two of them wrong. An overlap of techniques is not attribution, and with the
corrected mapping the list would change, so I did not use it. Attribution is in the assessment below, with
its sources. The mitigations in step 5 follow the alert and the corrected mapping.

### Kill Chain

- **Delivery:** the M.E.Doc backdoor. The victims did nothing wrong; they used their tax software.
- **Exploitation and installation:** the malware runs on the machines that use the software.
- **Inside the network:** credentials and SMBv1. The Kill Chain has no phase for spreading inside a
  network, which is where this attack did most of its damage.
- **Command and control:** the backdoor itself, which let the attackers run commands and take files through
  the software. Once the malware spreads, the text names no other channel.
- **Actions on objectives:** the boot structures and the files are encrypted and the machine reboots.

### Diamond Model

- **Victim:** first the organisations that used M.E.Doc; then every machine their networks could reach.
- **Capability:** one program with credential theft, two ways to spread with those credentials, two SMBv1
  exploits, and the encryption of the disk and the files.
- **Infrastructure:** the software's own development environment and its channel to its users. The text
  names no attacker server, so there is nothing external to block.
- **Adversary:** added last, with its sources (below).

### Assessment

- **It was destructive, not criminal.** The alert itself says it behaves more like destructive malware than
  ransomware; the files may not be recoverable even after payment, and the email address for confirming
  payment was shut down by its provider. The UK statement later said it masqueraded as a criminal enterprise
  and was meant principally to disrupt. High confidence. This is why the actor type *criminal* was changed
  in step 3.
- **The damage came from the network, not from the malware alone.** One trusted update channel was the way
  in; reused administrator credentials and unpatched SMBv1 were the way across. That is my reading of the
  chain and of the alert's mitigations. Moderate confidence.
- **Attribution, as recorded:** the UK government judged the Russian government, specifically its military,
  responsible, and the NCSC assessed that the Russian military almost certainly was; the White House
  attributed it to the Russian military the same day (15 February 2018). On 19 October 2020 the Department
  of Justice charged six officers of GRU Unit 74455, which researchers track as Sandworm Team among other
  names; the charges are allegations. Recorded as an assessment by governments, with its date, not as a
  fact of the incident.

## 5. Action

### Hunts

No queries here: each hunt is what to look for, in which data, and what a hit means. The query depends on
the tools a team has.

| Hunt | Data | What a hit means |
|---|---|---|
| The M.E.Doc program starting other programs | EDR process events on every machine that runs M.E.Doc | Tax software has little reason to start command shells or system tools. Isolate the machine and hand it to incident response |
| One account signing in to many machines within minutes, with WMI or PsExec starting a process on the target | Authentication logs and EDR process events | Spread with stolen credentials. Disable the account, isolate the source machine |
| Workstations talking SMB to other workstations | Firewall and network flow logs | Normal in few networks. A burst from one machine to many is the worm's other path |
| A program that is not a known tool reading the memory where Windows keeps credentials | EDR, where it records access to that process | Credential theft in progress. Treat every credential used on that machine as stolen |
| Raw writes to the disk's boot area, followed by a forced reboot | EDR, where it records raw disk access | The last step before the machine is lost. Isolate at once; the reboot is the point of no return |

### Mitigations, by the question they answer

- **Are we exposed (question 1):** find every M.E.Doc installation; separate those machines from the rest
  of the network until the vendor is cleared.
- **Can it spread (question 2):** apply MS17-010; disable SMBv1 and block SMB at the boundary; block
  traffic between workstations with host firewalls; restrict remote WMI and block remote execution with
  PsExec; give administrators separate accounts, with least privilege.
- **Can we recover (question 3):** backups kept offline and restored in a test. Do not pay: the alert is
  clear that payment may not bring the files back.

### The first day

| When | Action | The call, and why |
|---|---|---|
| First hour | Check the alert against the requirements: software, country, sector | We run M.E.Doc in Ukraine: act now, not in the weekly report |
| First hours | Isolate the Ukrainian office network; find every M.E.Doc machine | Delivery came through trusted software, so no external block helps |
| Day 1 | Run the five hunts; check the MS17-010 patch state everywhere | A hit on the first two goes straight to incident response |
| Day 1 | Close the spread paths: SMB between workstations, remote WMI and PsExec, shared administrator accounts | These are what turn one infected machine into a lost network |
| Day 2 | One page for the CISO: exposed or not, what we closed, recovery readiness | "Not exposed" is only said with the data it rests on |

## 6. Dissemination

| Who | What they get | What they decide |
|---|---|---|
| CISO and leadership | One page: exposed or not, the recovery risk, the cost of isolating the office | Isolate, and fund offline backups |
| IT operations | The mitigation list, in order | Patch, disable SMBv1, firewall rules, separate admin accounts |
| SOC | The five hunts and what to escalate | What to watch this week |
| Procurement and third-party risk | Which software can push code into our network, starting with M.E.Doc | Which suppliers to review first |
| Business continuity | The recovery question, with the backup test results | Whether the plan works without paying anyone |

One intrusion, five products. The SOC does not need the attribution; leadership does not need the hunts.

## 7. Feedback

Afterwards, ask: how long did it take to know whether we were exposed, and what would have made it faster?
Which other software has the same reach into the network as M.E.Doc had? Did the hunts find anything, and
did any of them fire on normal administration? Would the backups have been enough? The answers change the
requirements for the next case.

For the procedure itself, this run gives two items: the evaluators passed readings the text contradicts,
and the mapping chose techniques by their wording rather than by where in the attack they happen (an
exploit inside the network mapped as an exploit from the internet).

## What this case does not show

- **A tuned run.** The instructions and the worked examples come from another sector. With ones written for
  malware reports the draft and the mapping may well be better; that is not tested here.
- **A measurement.** This is one run on one text. A language model can answer differently on another run,
  so the counts above describe this run, not the procedure in general.
- **Live telemetry.** The hunts are written, not run.
- **Indicators.** None are listed. Hashes and addresses of a 2017 outbreak are of little use for hunting
  today; the behaviours are.

## Sources

- US-CERT, alert TA17-181A, *Petya Ransomware*, 1 July 2017, revised 15 February 2018,
  <https://www.cisa.gov/news-events/alerts/2017/07/01/petya-ransomware>.
- Microsoft, *MS17-010: Security update for Windows SMB Server*, 14 March 2017,
  <https://support.microsoft.com/help/4013389>.
- UK Government, *Foreign Office Minister condemns Russia for NotPetya attacks*, 15 February 2018,
  <https://www.gov.uk/government/news/foreign-office-minister-condemns-russia-for-notpetya-attacks>.
- The White House, *Statement from the Press Secretary*, 15 February 2018,
  <https://trumpwhitehouse.archives.gov/briefings-statements/statement-press-secretary-25/>.
- US Department of Justice, *Six Russian GRU Officers Charged in Connection with Worldwide Deployment of
  Destructive Malware and Other Disruptive Actions in Cyberspace*, 19 October 2020,
  <https://www.justice.gov/archives/opa/pr/six-russian-gru-officers-charged-connection-worldwide-deployment-destructive-malware-and>.
- OASIS, *STIX Version 2.1*, for the object and link types named in step 3,
  <https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html>.
- MITRE ATT&CK Enterprise, version 19: the catalogue file the run used, including its NotPetya entry,
  S0368. MITRE ATT&CK® is a registered trademark of The MITRE Corporation.
