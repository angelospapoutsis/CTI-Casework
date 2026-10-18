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

*A SIEM alert fires for suspicious PowerShell, T1059.001.*

- **ATT&CK** gives the technique and its tactic (Execution), not the Kill Chain phase. PowerShell can be
  exploitation, installation or command and control, so read the command line and the parent process
  first.
- **Kill Chain:** in the [ClickFix to Latrodectus case](../cases/2025-10-clickfix-fakecaptcha-latrodectus/),
  PowerShell's parent is cmd.exe, started from the Run dialog with curl piped into PowerShell, and it
  installs an MSI: exploitation of the user, moving into installation.
- **Diamond Model:** victim = the user and the workstation; capability = the downloader, the MSI and the
  loader; infrastructure = the compromised site and the payload domain; adversary last, as a candidate
  with a stated confidence.
- **Then pivot:** who else talked to that domain?

## The intelligence lifecycle

Direction → Collection → Processing → Analysis → Dissemination → Feedback. Direction (whose question is
this, and what decision does it change) and feedback (did it change anything) are the two phases teams
skip, and the reason their reports go unread. The [requirements playbook](../playbooks/intelligence-requirements.md)
is how I do the first one.
