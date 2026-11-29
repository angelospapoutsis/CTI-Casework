# NotPetya (June 2017), worked step by step

A well-known attack worked through the intelligence lifecycle with the procedure I use: from the first
questions, through turning the public text into structured intelligence and checking it in seven stages,
to the ATT&CK mapping, the hunts and who gets what. The facts come from public government sources, listed
at the end; the analysis, the mapping, the hunts and the walkthrough are mine. There is no code in this
case: every step is described by what it does and what it produced here.

The input text, written in my words from the first public alert, is in [incident.md](incident.md).

## TL;DR

- **What happened:** on 27 June 2017 a malware later called NotPetya came in through a backdoor in M.E.Doc,
  Ukrainian tax accounting software, stole credentials, spread inside networks with them and with two SMBv1
  exploits, and made machines unusable by encrypting the disk's boot structures and the files.
- **What it was:** a destructive attack presented as ransomware. Paying could not bring the files back.
- **Who:** nobody said on day one. In February 2018 the UK and the US governments attributed it to the
  Russian military; in October 2020 the US Department of Justice charged six officers of GRU Unit 74455.
- **What the procedure caught:** the attribution that a model draft adds by habit is removed in Stage 4,
  because the incident text does not state it; it comes back later as an assessment with its sources.
- **What to do first:** find every machine that runs M.E.Doc or can be reached from one, then close the
  paths it spreads on: shared administrator credentials, remote WMI and PsExec, unpatched SMBv1.

## The steps at a glance

| Step | Question it answers | What it produced in this case |
|---|---|---|
| 1. Direction | What do the decision makers need to know, and by when? | Four questions for the first day, ranked |
| 2. Collection | Where do the answers come from, and how far can I trust them? | Five public sources, dated and graded, and the internal data to check |
| 3. Processing | How does the text become structured, checked intelligence? | A STIX 2.1 bundle, walked through the seven validation stages |
| 4. Analysis | What does it mean for us? | ATT&CK mapping with an audit, Kill Chain, Diamond Model, assessment |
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

## 3. Processing: from the text to a checked STIX bundle

This is the procedure I use to turn a report into structured intelligence. A locally hosted language model
reads the incident text and writes a STIX 2.1 bundle: the malware, the tools, the behaviours, the
vulnerability, the infrastructure and the links between them. A model's draft is never trusted as it is,
so seven validation stages check and repair it before anything is mapped or shared. The pipeline and its
code are not public; what follows is what each stage does, not how it is built.

**For this case I did not run the pipeline.** I wrote the draft by hand, with the kinds of mistakes model
drafts make and the stages exist for, and walked it through the stages myself, applying their rules. The
draft and every verdict below are mine.

### The draft

| Object | What the draft holds | What is wrong with it |
|---|---|---|
| Malware *NotPetya* | name, *malware_types* ransomware, first seen 27 June 2017 | *is_family* missing; id not in STIX form |
| Tools *Mimikatz*, *PsExec* | names, tool types | nothing |
| Six behaviours (attack patterns) | the supply-chain backdoor, credential theft, spread with stolen credentials, SMBv1 exploitation, boot record modification and reboot, file encryption | nothing yet; these are what the mapping works on |
| Vulnerability *MS17-010* | name | nothing yet |
| Infrastructure *M.E.Doc development environment* | name | *infrastructure_types* missing |
| Threat actor *Sandworm Team* | name, actor type | the text names no actor |
| Indicator | a file hash pattern, valid until a date | the text gives no hash and no expiry |
| Links | the malware uses each behaviour and both tools, exploits MS17-010, is delivered by the M.E.Doc infrastructure, is authored by the threat actor; the SMBv1 behaviour uses Mimikatz | the last two are not in the text |

### The seven stages on this draft

| Stage | What it checks | What it did here |
|---|---|---|
| 1. Schema validation | Every object against the schema of its type: required fields present, types, vocabularies, formats | Listed *is_family* missing on the malware, *infrastructure_types* missing on the infrastructure, and the malformed ids. Id errors are left to Stages 6 and 7, not sent to the model, so that it does not start renaming objects |
| 2. Model correction | The same model gets back its draft, the text and the errors, and fixes only where the text supports it, keeping what was valid | Added *is_family* true (the text names a malware family). Added a CVE number to MS17-010 that the text does not give. Could not classify the infrastructure: the text says nothing about it |
| 3. Schema validation again | The same checks on the corrected bundle | Clean except the infrastructure's missing category |
| 4. Every value against the text | For each value: does the text state it, imply it, or neither? A value found word for word is stated without asking. Unsupported values are removed by fixed rules | The threat actor's name is unsupported, and a name has no neutral value to fall back on, so the actor is removed. The indicator's hash is unsupported, so the indicator is removed. The CVE number is an unsupported list item and is removed. *Ransomware* is kept without asking the model: the word is in the text, in the very sentence that says the malware behaves more like destructive malware than ransomware |
| 5. Every link against the text | Each link, shown as a sentence (source, link, target), judged as a whole | "The SMBv1 exploitation uses Mimikatz" is unsupported: the text gives Mimikatz to the credential theft. Deleted. "M.E.Doc delivers NotPetya" is stated in paraphrase and kept |
| 6. Required fields, enforced without the model | Every object again against its schema; links to removed objects dropped; invalid corrections undone | The infrastructure keeps its place with category *unknown* instead of being deleted (the CTI form of the stages; the original form removes it). The "authored by" link points at the removed actor and is dropped |
| 7. Identifiers | Every object gets a fresh STIX identifier and every reference is rewritten to match | All ids replaced; every link still points at the same object |

**What the stages show here.** They check support in the text, not truth in the world. The CVE number may
well be right, and the actor became the official attribution eight months later, but neither is in the
incident text, so neither belongs in a bundle extracted from it. They come back in step 4, as analysis with
a source and a date. *Ransomware* survives because the word is in the text, although the sentence it is in
says the opposite: the word-for-word rule matches words, not meaning. That it was the wrong label is an
analyst's judgement, made in step 4.

After the stages the bundle is mapped to ATT&CK (next step), then becomes an event for sharing and
individuals in the knowledge graph.

## 4. Analysis

### ATT&CK, one behaviour at a time

How the mapping step works in my procedure:

1. Each behaviour of the checked bundle is mapped on its own.
2. The behaviour is restated from its name, as the act it names. Its description often retells the whole
   incident and pulls every behaviour towards the same techniques.
3. Candidate techniques are retrieved from a pinned ATT&CK catalogue, and the choice is made among them.
4. Every choice cites a sentence of the text that is about that behaviour. A sentence about another
   behaviour is rejected, however well it reads.
5. A second opinion checks each choice; a refuted one is dropped.
6. ATT&CK groups known to use a technique are context, never attribution: they are not put on the shared
   event.

For this case I made the choices myself, by those rules, and then ran
[attack_audit.py](../../tools/attack_audit.py) on them against the pinned catalogue (858 technique
entries, 697 current) and the incident text.

| Behaviour | Technique | Tactic | Evidence in the text | Audit | My call |
|---|---|---|---|---|---|
| Backdoor in M.E.Doc's development environment | T1195.002 Compromise Software Supply Chain | Initial access | "A backdoor in the development environment of M.E.Doc" | Moderate: the sub-technique cannot be checked by name | Kept: the backdoor was in the software itself, not in a dependency or hardware |
| Credential theft | T1003 OS Credential Dumping | Credential access | "steals Windows credentials with a modified version of the Mimikatz tool" | High | Kept at the parent: the text does not say where the credentials are read from |
| Spread with stolen credentials | T1078 Valid Accounts | Stealth, persistence, privilege escalation, initial access, as the catalogue lists them | "uses the stolen credentials with the WMIC tool or with PsExec" | High | Kept |
| | T1047 Windows Management Instrumentation | Execution | "uses the stolen credentials with the WMIC tool" | High | Kept |
| | T1569 System Services (proposed as T1569.002 Service Execution) | Execution | "with PsExec to run itself on other machines of the same network" | Moderate: the sub-technique is not named, use the parent | Followed: that PsExec runs its payload as a service is my knowledge, not the text's |
| SMBv1 exploitation | T1210 Exploitation of Remote Services | Lateral movement | "spreads through two exploits of SMBv1, EternalBlue and EternalRomance" | High | Kept |
| Boot record modification and reboot | T1561.002 Disk Structure Wipe | Impact | "modifies the master boot record to enable the encryption of the master file table" | Moderate: the sub-technique is not named | Overruled: the master boot record is the disk structure this sub-technique describes. Bootkit was considered and rejected: the boot code is there to destroy, not to persist |
| | T1529 System Shutdown/Reboot | Impact | "and then reboots the system" | High | Kept |
| File encryption | T1486 Data Encrypted for Impact | Impact | "encrypts files with a dynamically generated 128-bit AES key" | High | Kept |

Every ID was valid and current, and every quote was found word for word in the text. The two flags were
decided in opposite directions, each for a stated reason: the audit checks, the analyst decides. A valid ID
with a real quote can still be the wrong technique; the audit cannot tell, which is why the last column
exists.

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
  and was meant principally to disrupt. High confidence.
- **The damage came from the network, not from the malware alone.** One trusted update channel was the way
  in; reused administrator credentials and unpatched SMBv1 were the way across. That is my reading of the
  chain and of the alert's mitigations. Moderate confidence.
- **Attribution, as recorded:** the UK government judged the Russian government, specifically its military,
  responsible, and the NCSC assessed that the Russian military almost certainly was; the White House
  attributed it to the Russian military the same day (15 February 2018). On 19 October 2020 the Department of Justice charged six officers of GRU Unit 74455, which
  researchers track as Sandworm Team among other names; the charges are allegations. Recorded as an
  assessment by governments, with its date, not as a fact of the incident.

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

## What this case does not show

- **A real pipeline run.** The draft and the stage verdicts are mine. A model's draft would differ, and so
  would some verdicts; the rules are the same.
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
- MITRE ATT&CK Enterprise catalogue, the pinned copy described above. MITRE ATT&CK® is a registered
  trademark of The MITRE Corporation.
