# Hunting Lunar Spider's FakeCaptcha chain in Microsoft Defender

Microsoft Defender for Endpoint advanced hunting (KQL). **Tested:** written against the Defender
schema and the documented chain; not yet run against live telemetry.

| # | File | Layer | Signal | Relation to the source report |
|---|---|---|---|---|
| 1 | [01_igfxsdk_outside_windows.kql](01_igfxsdk_outside_windows.kql) | Anchor | igfxSDK.exe running outside System32 and SysWOW64 | Adapted from the source report's query |
| 2 | [02_wtsapi32_written_outside_windows.kql](02_wtsapi32_written_outside_windows.kql) | Anchor | wtsapi32.dll written outside the system directories | Adapted from the source report's queries (which also check image loads and the revoked certificate) |
| 3 | [03_igfxsdk_network.kql](03_igfxsdk_network.kql) | Anchor | igfxSDK.exe making network connections | Adapted from the source report's query |
| 4 | [04_run_dialog_paste_chain.kql](04_run_dialog_paste_chain.kql) | Behaviour | explorer.exe → cmd.exe (curl \| powershell), then PowerShell → silent msiexec | **New.** Process-telemetry view of the paste, next to the source report's RunMRU registry query |
| 5 | [05_discovery_burst.kql](05_discovery_burst.kql) | Discovery | four or more enumeration tools on one host in ten minutes | **New** |

## How they are ordered, and what the Pyramid of Pain says about them

The table is ordered by **fidelity**: how sure you can be that a hit is real. Queries 1 to 3 are the
most certain, but on David Bianco's Pyramid of Pain they sit in the middle, as this campaign's host
artefacts: harder to change than hashes or domains, but the actor can swap them for another signed
side-loading pair. Queries 4
and 5 target behaviour, the top of the pyramid: the paste-and-run chain and the discovery burst survive
that swap. Hashes and domains, the cheapest thing for the actor to change, are left to the source report's
indicator list.

The source report's own **RunMRU** query (credited there to Manuel Arrieta's analysis) catches the pasted command in the
registry. Query 4 catches the same moment in process telemetry, so for this chain one still fires if
the other's data source is missing.

## What a hit means

- **Query 1, 2 or 3:** treat it as confirmed until shown otherwise. Isolate the host, hand over to
  incident response, and pivot: who else ran igfxSDK.exe from a user profile, who else contacted the
  same destination.
- **Query 4:** high suspicion when both parts appear on one host within a minute. Read the URL that curl
  fetched and what the MSI installed. A paste from the Run dialog that ends in a silent install is this
  pattern until shown otherwise; administrators pasting install one-liners are the false positive to rule
  out. Part 2 alone is lower suspicion: software deployment scripts produce the same process tree.
- **Query 5 alone:** low suspicion until tuned. IT administrators and inventory scripts run the same
  commands. Exclude known admin accounts and management servers, then read what is left together with
  queries 1 to 4.

## What these will not tell you

The source report notes that there is no telemetry after Latrodectus executes. "No hits" from these queries means no
evidence of this chain **in the telemetry you have**: say which data sources were present (process,
file, network and registry events) and for how long, rather than "we are not affected".

Indicators (payload and C2 domains, hashes) are in the [source report](../README.md) and are deliberately
not repeated here.
