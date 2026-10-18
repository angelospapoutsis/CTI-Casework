---
marp: true
paginate: true
title: "ClickFix and FakeCaptcha: a 10-minute SOC briefing"
---

# ClickFix and FakeCaptcha
### A 10-minute SOC briefing, built on public reporting on Lunar Spider (NVISO Labs, October 2025)

The user runs the malware for the attacker. No exploit, no attachment.

---

## What it is

- A web page shows a fake CAPTCHA or a fake error.
- It tells the visitor to press **Win+R**, paste, and press Enter.
- The page has already put a command on the clipboard.
- ATT&CK added a technique for exactly this in 2025: **T1204.004 Malicious Copy and Paste**.

Why it works: the user does it themselves, so email filtering, attachment sandboxing and the browser's
download warnings never see a file.

---

## The Lunar Spider version

1. Compromised legitimate websites serve the fake CAPTCHA.
2. The pasted command runs **cmd**, which uses **curl** to fetch PowerShell code and pipes it into
   **PowerShell**; that installs an **MSI** silently.
3. The MSI drops a signed Intel binary, **igfxSDK.exe**, next to a malicious **wtsapi32.dll**, and
   registers the binary in a **Run key**.
4. The binary side-loads the DLL: **Latrodectus V2**, which calls home over HTTPS and enumerates the domain.

Earlier reporting has Lunar Spider handing its access to ransomware operators. Reporting places it in Europe,
mainly Germany, mostly against the financial sector.

---

## What to look for, most certain first

| Signal | Why it holds |
|---|---|
| igfxSDK.exe running from a user profile | The real one lives under the Windows directory |
| wtsapi32.dll written outside System32, SysWOW64 and WinSxS | A system DLL name in a user folder is side-loading |
| igfxSDK.exe making network connections | A graphics component has no reason to call out |
| explorer.exe → cmd.exe (curl \| powershell) → silent msiexec | The shape of this pasted Run-dialog command |
| A new RunMRU entry holding a PowerShell command | Windows records what was pasted into Run |
| nltest, net group, wmic, systeminfo in one burst | Harmless alone, telling together |

The first three are the most certain, but the actor can swap the binary and the DLL. The paste chain and
the discovery burst are behaviour, and survive that swap. Domains and hashes are cheapest of all to change.

---

## The triage call

- **Intel binary or DLL signal:** isolate the host, open an incident, pivot to who else has it.
- **The paste chain alone:** read the command line. cmd started from the Run dialog, fetching with curl
  into PowerShell and ending in a silent MSI install, is this pattern until shown otherwise.
- **Discovery burst alone:** check it against admin accounts and management servers first.
- **Nothing found:** say which telemetry you looked at and for how long. The source report also has no
  telemetry after Latrodectus executes.

---

## One alert, three frameworks

*SIEM alert: suspicious PowerShell, T1059.001.*

- **ATT&CK** gives the technique and its tactic (Execution), not the Kill Chain phase: PowerShell can be
  exploitation, installation or command and control. Open the command line and the parent process first.
- **Kill Chain:** here PowerShell's parent is cmd.exe, started from the Run dialog with curl piped into
  PowerShell, and it installs an MSI: exploitation of the user, moving into installation, because the MSI
  plants the side-loading pair and the Run key.
- **Diamond Model:** victim = the user and the workstation; capability = the PowerShell downloader, the
  MSI and Latrodectus; infrastructure = the compromised site and the domain serving the MSI; adversary =
  Lunar Spider as a candidate only, at low confidence, until more than one alert agrees.
- **Then pivot:** who else talked to that domain? Who else runs igfxSDK.exe from a user profile?

---

## What to do this week

- Run the hunts in [`hunts/`](hunts/) and the source report's own queries.
- Tell users: **no legitimate CAPTCHA ever asks you to press Win+R.**
- Consider restricting the Run dialog for users who do not need it, and alerting on cmd.exe or
  PowerShell started by explorer.exe that fetches a URL.
- Read the source report for the indicators and the URLScan hunting queries (they need URLScan Pro):
  <https://blog.nviso.eu/2025/10/01/lunar-spider-expands-their-web-via-fakecaptcha/>
