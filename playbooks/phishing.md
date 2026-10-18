# Phishing: from one reported email to a closed case

How I work a phishing report through the intelligence lifecycle, and what each team gets out of it. It
covers credential phishing and malicious links or attachments, reported by a user or caught by the mail
gateway. If the attachment or link delivers malware, the [malware playbook](malware.md) takes over from
the analysis step.

## 1. Direction: the questions to answer

- Who else received it, and is it bulk or targeted?
- Did anyone click, enter credentials, approve an MFA prompt or run something?
- If credentials were taken, has anyone used them yet?

These decide everything that follows. A bulk lure that nobody clicked is a block-and-purge; a targeted
lure with one submitted password is an incident.

## 2. Collection and triage: the first 30 minutes

- **Get the original**, as an `.eml` or from the quarantine, not a forwarded copy: an inline forward loses
  the original headers.
- **Headers:** From against Return-Path and Reply-To, SPF, DKIM and DMARC results, the sending IP and
  its hosting. A pass on all three only proves the message really came from that domain, not that the
  domain is honest.
- **Links:** expand them and detonate in a sandbox (urlscan.io, ANY.RUN), never from a workstation.
  Check the domain's age, registrar, hosting and TLS certificate.
- **Attachments:** hash lookup (VirusTotal, MalwareBazaar), then a sandbox. HTML smuggling, archives,
  LNK or ISO files go to the malware playbook.
- **Scope:** message trace across the tenant by sender, subject and URL: who received it, who opened it,
  who clicked (proxy, DNS and safe-link click logs).
- **Identity:** for anyone who clicked, the sign-in logs: a new IP, ASN, country or device, MFA prompts,
  and a session used from two places at once, a sign of adversary-in-the-middle token theft.

## 3. Analysis

- **What kind of kit:** a static fake login page, or an adversary-in-the-middle proxy that relays the
  real login and steals the session cookie. With the second, MFA did not protect the user, and a password
  reset alone is not enough: the sessions must be revoked.
- **ATT&CK:** T1566.001 / .002 / .003 (attachment, link, via a service), T1598 when the goal is
  information, then T1557 Adversary-in-the-Middle, T1539 Steal Web Session Cookie and T1078 Valid
  Accounts when the credentials are used. Afterwards look for T1564.008 Email Hiding Rules and
  T1114.003 Email Forwarding Rule.
- **Kill Chain:** did it stop at delivery (received, not clicked), reach exploitation (credentials
  entered) or go further (new inbox rules, internal phishing, payment fraud)?
- **Diamond Model:** pivot from the infrastructure, sending IP, phishing domain, hosting and certificate,
  to sister domains and other victims. Name an adversary only with a stated confidence.

## 4. Action

- Block the sender, the domains and the URLs, with an expiry date, because they rotate.
- Purge the message from every mailbox.
- For anyone who submitted credentials: reset the password, revoke sessions and refresh tokens, and check
  for new MFA methods, inbox rules and OAuth app consents.
- Report the phishing site for takedown.

## 5. Dissemination: who gets what

| Team | What they get |
|---|---|
| SOC / MDR | Indicators with TLP and expiry, and a detection for the lure pattern, not only the domain |
| Incident response | The list of users who submitted credentials, with a timeline |
| Threat hunting | Sign-ins from the phishing infrastructure, new inbox rules, new OAuth consents |
| Identity team | Forced resets, session revocation, conditional-access gaps the lure exposed |
| Fraud / payments | Anything touching payment details or customers (invoice and BEC lures) |
| Staff | A short awareness note with a screenshot of the lure |
| Leadership | Three lines: what happened, who was affected, whether it is contained |
| Sector peers | The campaign through MISP or an ISAC, at the TLP the content allows |

## 6. Feedback

Did the gateway or a detection catch it, or a user? How many reported it against how many received it?
Update the detection, the block policy and, if the lure was new, the intelligence requirements.

## Pitfalls

- "Nobody clicked" is only true for the logs you checked: say which, and over what period.
- Blocking the domain is not the fix; the next campaign uses a new one. The lure pattern and the
  sign-in behaviour are what last.
