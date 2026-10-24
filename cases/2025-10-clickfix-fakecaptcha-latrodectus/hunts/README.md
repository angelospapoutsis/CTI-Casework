# Hunting Lunar Spider's FakeCaptcha chain in Microsoft Defender

Microsoft Defender for Endpoint advanced hunting (KQL). The queries for this campaign's host artefacts
are the source report's own: run them as published, from the section *KQL Hunting Queries* of
[NVISO's post](https://blog.nviso.eu/2025/10/01/lunar-spider-expands-their-web-via-fakecaptcha/). The
two here add the behaviour those queries do not cover. **Tested:** written against the Defender schema
and the documented chain; not yet run against live telemetry.

| Layer | Query | Signal | Relation to the source report |
|---|---|---|---|
| 1 Anchor | The source report's KQL queries ([NVISO's post](https://blog.nviso.eu/2025/10/01/lunar-spider-expands-their-web-via-fakecaptcha/), *KQL Hunting Queries*) | igfxSDK.exe outside the Windows directories, wtsapi32.dll written or loaded outside them, the revoked certificate, igfxSDK.exe network connections, the RunMRU entry | The report's own; not copied here |
| 2 Behaviour | [01_run_dialog_paste_chain.kql](01_run_dialog_paste_chain.kql) | explorer.exe → cmd.exe (curl \| powershell), then PowerShell → silent msiexec | **New.** Process-telemetry view of the paste, next to the source report's RunMRU registry query |
| 3 Discovery | [02_discovery_burst.kql](02_discovery_burst.kql) | four or more enumeration tools on one host in ten minutes | **New** |

## How they are ordered, and what the Pyramid of Pain says about them

The table is ordered by **fidelity**: how sure you can be that a hit is real. The source report's
queries are the most certain, but on David Bianco's Pyramid of Pain they sit in the middle, as this
campaign's host artefacts: harder to change than hashes or domains, but the actor can swap them for
another signed side-loading pair. The two queries here target behaviour, the top of the pyramid: the
paste-and-run chain and the discovery burst survive that swap. Hashes and domains, the cheapest thing
for the actor to change, are left to the source report's indicator list.

The source report's own **RunMRU** query (credited there to Manuel Arrieta's analysis) catches the pasted command in the
registry. Query 01 catches the same moment in process telemetry, so for this chain one still fires if
the other's data source is missing.

## What a hit means

- **The source report's queries:** a hit on the Intel binary or its DLL is treated as confirmed until
  shown otherwise. Isolate the host, hand over to incident response, and pivot: who else ran igfxSDK.exe
  from a user profile, who else contacted the same destination.
- **Query 01:** high suspicion when both parts appear on one host within a minute. Read the URL that curl
  fetched and what the MSI installed. A paste from the Run dialog that ends in a silent install is this
  pattern until shown otherwise; administrators pasting install one-liners are the false positive to rule
  out. Part 2 alone is lower suspicion: software deployment scripts produce the same process tree.
- **Query 02 alone:** low suspicion until tuned. IT administrators and inventory scripts run the same
  commands. Exclude known admin accounts and management servers, then read what is left together with
  the source report's queries and query 01.

## What these will not tell you

The source report notes that there is no telemetry after Latrodectus executes. "No hits" from these queries means no
evidence of this chain **in the telemetry you have**: say which data sources were present (process,
file, network and registry events) and for how long, rather than "we are not affected".

Indicators (payload and C2 domains, hashes) are in the [source report](../README.md) and are deliberately
not repeated here.
