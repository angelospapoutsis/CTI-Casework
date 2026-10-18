# Building intelligence requirements with a client or stakeholders

Requirements decide what a threat intelligence team collects, analyses and reports. Without them the
team produces reports nobody reads. This is how I would build them with a client or with the internal
teams a CTI function serves.

## The steps

1. **Stakeholders and their decisions.** Who consumes the intelligence (CISO, SOC, incident response,
   fraud, risk, the red team) and which decisions each one owns. A requirement that changes no decision
   is not a requirement.
2. **Business context.** Crown jewels, sector, countries, technology stack, key third parties, and the
   regulation that applies (for example DORA or NIS2 in Europe).
3. **Threat model.** Which actor types and campaigns plausibly target this organisation, from sector
   reporting, past incidents and peers.
4. **Priority intelligence requirements (PIRs).** A few, ranked, each tied to a decision.
5. **Specific questions.** Break each PIR into questions that collection can actually answer.
6. **Collection plan.** For each question: the sources (internal telemetry, open sources, vendor feeds,
   ISACs, deep and dark web monitoring), an owner and a frequency.
7. **Deliverables and cadence.** Strategic (a quarterly threat landscape for leadership), operational
   (campaign and actor alerts for the SOC and incident response), tactical (indicators and detections
   straight into the SOC's tools).
8. **Feedback and review.** Ask the consumers whether the products changed anything; count the
   detections, blocks and decisions they led to; review the PIRs every six to twelve months, or after a
   major incident or change.

## Example PIRs for a European bank

| PIR | Decision it serves | Example questions |
|---|---|---|
| Which financially motivated actors are targeting European banks' staff and customers now? | Detection and awareness priorities | Which initial-access techniques are current? Which loaders and access brokers? |
| Which exploited vulnerabilities affect our internet-facing and third-party technology? | Patch priority | Is it exploited in the wild? Is a fix available? Are we exposed? |
| Are our credentials, data or access being sold or discussed? | Incident response and account resets | Which accounts? How recent? Which source? |

## Maturity assessments

When the client asks how good their threat intelligence is, assess the current state against a maturity
model (requirements, collection, analysis, dissemination, feedback, people and tooling), then give them a
roadmap they can actually run: a few changes with owners and dates, not a list of everything missing.
