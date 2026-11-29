# NotPetya: the incident text

This is the text the case starts from, the input to the extraction step. I wrote it in my own words from
the US-CERT alert of 1 July 2017 (TA17-181A, [sources](README.md#sources)). It says only what was public in
the first days, and nothing about who was behind the attack: no government had said so yet.

---

On 27 June 2017 a destructive malware variant, later called NotPetya, began to spread through Windows
networks. The delivery mechanism was M.E.Doc, Ukrainian tax accounting software. A backdoor in the
development environment of M.E.Doc, active since at least 14 April 2017, let the attackers run arbitrary
commands, exfiltrate files and run exploits on the machines that used the software.

Once on a machine, the malware steals Windows credentials with a modified version of the Mimikatz tool. It
uses the stolen credentials with the WMIC tool or with PsExec to run itself on other machines of the same
network. It also spreads through two exploits of SMBv1, EternalBlue and EternalRomance, which the Microsoft
update MS17-010 of 14 March 2017 fixed.

With administrator rights, the malware modifies the master boot record to enable the encryption of the
master file table and of the original master boot record, and then reboots the system. It also encrypts
files with a dynamically generated 128-bit AES key. A ransom note on the C: drive gives a Bitcoin wallet and
a personal installation key, but the files may not be recoverable even if the ransom is paid, and the email
address the note gives for confirming payment was shut down by its provider. The malware behaves more like
destructive malware than like ransomware.
