# Threat actor types and the frameworks: what each answers, and where it is used

## Threat actor types

| Type | What they want | Examples relevant to European finance |
|---|---|---|
| Nation-state | Espionage, pre-positioning, disruption; North Korea also steals money | Russia: APT28, APT29, Sandworm. China-nexus groups exploiting edge devices. North Korea: Lazarus clusters |
| eCrime | Money: initial access, ransomware, data extortion, fraud | Lunar Spider (Latrodectus loader, access for ransomware operators); Scattered Spider (help-desk social engineering); ransomware affiliates |
| Hacktivist | Attention, disruption | NoName057(16): DDoS against European banks and government sites |
| Insider | Money, grievance, or plain negligence | An employee leaking data or helping fraud |

## Intelligence levels

| Level | Consumer | Horizon | Question it answers |
|---|---|---|---|
| Strategic | Board, CISO | Months to years | Where to invest, what our risk is |
| Operational | SOC lead, incident response, TI team | Days to weeks | Who is coming for us and how they work |
| Tactical | Detection engineers, analysts | Now | What exactly to block, hunt or detect |

Same intrusion, three products. The mistake is writing one report and sending it to everyone.

## The frameworks

| Framework | Answers | Where it is used |
|---|---|---|
| Cyber Kill Chain | How far did the attack get? | Incident scoping, leadership briefings: "stopped at delivery" against "reached installation" |
| MITRE ATT&CK | Exactly which technique? | Detection coverage, threat hunting, red team and TIBER-EU emulation |
| Diamond Model | Who, with what, through which infrastructure, against whom? | Pivoting from one vertex to the others, clustering incidents, attribution with a stated confidence |
| Pyramid of Pain | What hurts the actor to change? | Prioritising hunts: behaviour first, then tools and artefacts, indicators last |

They are not alternatives. The Diamond Model's *phase* meta-feature is where the Kill Chain phase goes, and
its capability vertex is where the ATT&CK techniques go: one event, all three answers.

## One alert, all three

*An EDR alert fires for WMI starting a process on another machine, T1047.*

- **ATT&CK** gives the technique and its tactic (Execution), not the Kill Chain phase. WMI is everyday
  administration, so look at the account, the source machine and what was started before anything else.
- **Kill Chain:** in the [NotPetya case](../cases/2017-06-notpetya/), WMI with stolen credentials is the
  malware spreading inside the network, after installation and before the actions on objectives: the
  stretch the Kill Chain has no phase for.
- **Diamond Model:** victim = the target machine and whoever relies on it; capability = the malware, its
  credential theft and its use of WMI and PsExec; infrastructure = the source machine inside our own
  network, and upstream the software update channel that brought the malware in; adversary last, as a
  candidate with a stated confidence.
- **Then pivot:** which other machines did that account, or that source machine, reach in the same minutes?

## The intelligence lifecycle

Direction → Collection → Processing → Analysis → Dissemination → Feedback. Direction (whose question is
this, and what decision does it change) and feedback (did it change anything) are the two phases teams
skip, and the reason their reports go unread. The [requirements playbook](../playbooks/intelligence-requirements.md)
is how I do the first one.
