# SOC metrics: assume your own reporting pipeline is the adversary

Every SOC I have run or assessed has one metric that behaves suspiciously well: MTTD trending down, MTTR trending down, tickets closed, uptime green. My thesis after twelve years of red-teaming blue teams: a SOC metric that never looks bad is not a measurement, it is an output of the incentives you designed. When you attach a KPI to a team, you attach a target, and the team will optimize the target, not the threat. Good metrics have to be designed like security controls -- assume a motivated adversary who, in this case, works inside your own reporting pipeline. Everything below is about building measurements that survive contact with the people they measure.

## Goodhart's tax: the mental model that prices every metric

The organizing frame I use is **Goodhart's tax**: every metric you publish charges a tax, paid in behavior you did not want; the size of the tax is proportional to how much the measured party influences the numerator versus the denominator. The model explains why some metrics rot in weeks and others survive years. Alert-resolution KPIs rot fastest because the analyst controls both sides of the number -- close faster, close wider, and the metric improves by lunchtime. MTTD rots more slowly but just as surely, because the cheapest way to move mean-time-to-detect down is to add noisy early-firing sensors, which is a behavior you did not want. External-discovery share, by contrast, is expensive to game: the events that feed it come from outside the SOC (a reporter email, a law-enforcement call, a red-team finding), so improving the number requires either genuinely better detection or suppressing external reporters -- and the second option is visible. The design rule: measure the tax before the metric ships by asking what the laziest path to a better number is, and if the lazy path is cheaper than the honest path, redesign the measurement, because the lazy path will be found. It also prices honesty in the other direction: a metric that cannot be gamed at all is usually one nobody can influence, which means it drives nothing -- the goal is not zero tax, it is placing the tax where gaming costs an adversary rather than corrupting the signal.

## The alert-resolution KPI: throughput of a bureaucracy, sold as detection health

The classic failure is the alert-resolution KPI. Analysts close alerts to keep the queue under SLA; the auto-closer or bulk-resolve-with-same-reason-code pattern does the rest; mean time to respond drops while actual detection stays flat. You measured throughput of a bureaucracy and reported it as detection health. The mechanism repeats everywhere: the metric creates a cost for keeping an alert open and no cost for closing it wrongly, so the equilibrium is false closure. The structural fixes: sample analyst closures and re-review them independently; never let one team own both the detection and the metric that judges it; and make the closure reason code a controlled field whose distribution is itself monitored -- a reason code that suddenly dominates is a gaming signal, not a workload signal. I have watched metrics behave themselves for a quarter purely because the person computing them changed, which tells you how much of the variance is incentive, not capability.

## MTTD is unmeasurable as defined, so everyone measures the wrong thing

Honest truth: you can only compute time-to-detect for incidents you actually detected, which biases the number toward your strong areas. A SOC with great email detection and zero OT visibility reports a beautiful MTTD built entirely from phishing cases; the average hides that an attacker dwelling in the OT network for nine months would never enter the denominator. The trap is that MTTD rewards noisy sensors -- add enough low-value detections that fire early and often, and time-to-detect falls while triage capacity burns. My denominator-honest variant: measure time-to-detect against incidents discovered by any source outside the SOC -- an external report, a law-enforcement call, a red-team finding, a user complaint. That external-discovery rate is the metric that hurts, and it is the one worth trending. If half your serious incidents arrive by reporter email rather than a rule firing, no amount of MTTD polish changes what you work on. The math is also straightforward once stated: external-discovery share is a bounded, hard-to-game fraction, and every point of it is an incident your sensor fleet priced as undetectable.

## ATT&CK coverage: the easiest metric in the industry to fake

Mapping detections to MITRE ATT&CK techniques and reporting a "coverage percentage" is the current fashion, and the easiest metric in the industry to game. A technique counts as "covered" if a vendor marketing matrix checks the box, or if one correlation rule written years ago still fires on a synthetic event. Coverage without validated telemetry is a spreadsheet artifact. What makes ATT&CK-based measurement real is testing: purple-team exercises, atomic tests against production-equivalent sensors, and the discipline of marking a technique covered only when the detection actually fired and the alert landed in the queue with the right severity. The atomic validation itself is boring and should be scripted, because a validation step nobody runs is a validation step that lies:

```
# atomic validation: fire the technique, then require the alert ref
Invoke-AtomicTest T1558.003 -GetPrereqs
Invoke-AtomicTest T1558.003
# success criterion: SIEM query returns an event with rule.id=<the rule>
#   and severity=<expected>, within the alerting SLA -- otherwise the
#   ledger row moves to tested-and-missed, not covered
```

The validation ledger I keep is deliberately blunt:

| ATT&CK technique | Detection asset | Validated? | Evidence artifact | Last test |
|---|---|---|---|---|
| T1003.001 LSASS memory | EDR + sigma rule | yes | purple-team run log, alert ID | 2026-09 |
| T1558.003 Kerberoasting | 4769 enc=0x17 rule | yes | test SPN roast, SIEM event ref | 2026-10 |
| T1078 valid accounts | anomaly rule | tested-and-missed | rule gap ticket DET-118 | 2026-11 |
| T1190 exploit public app | WAF + FPs | untested | none | -- |

The "tested-and-missed" row is the most valuable cell in the document, because it converts a compliance abstraction into a detection-engineering backlog item. Coverage becomes a map of where your sensor network is blind rather than a scoreboard. When we ran red-team operations against well-staffed SOCs, the gaps we exploited were never random -- they clustered in exactly the technique cells nobody had validated, while the dashboard reported high coverage because a product matrix said so.

## The operator's decision path: what to measure when you can measure everything

The decision tree starts with the metric candidate list. **Fork one: the metric is easy to compute from data you already have.** The tempting move is to ship it -- alert counts, closure rates, and SLA percentages fall out of the ticketing system for free, and free metrics feel like progress. Wrong turn: the cost of a metric is not computation, it is the behavior it manufactures, and the free ones are free because the ticketing system was built to track work, not truth. Price Goodhart's tax first and let the tax, not availability, decide what ships. **Fork two: a metric came back bad -- external-discovery share is 40 percent and rising.** The tempting move is to reframe it ("the denominator changed after the merger") or bury it in an appendix. Wrong turn: a metric that only appears in good weather is marketing, and analysts know which numbers leadership shows only when they flatter -- they calibrate their honesty to yours within a quarter. The right move is to present the bad number with its implication attached ("two of our last five serious incidents arrived by email, and neither would have tripped a rule we own"), because a leader who absorbs one bad number earns truthful numbers for years. **Fork three: someone proposes a coverage percentage for the board.** The tempting move is a single number -- boards like single numbers. Wrong: a percentage over an unvalidated denominator is the most gameable artifact in the industry, and it will be quoted back during the incident that exploited the untested cells. The right move is the validated-fraction form: "of the 42 techniques relevant to our threat model, 11 are test-validated, 6 tested-and-missed, 25 untested" -- slower to say, impossible to fake, and it converts directly into budget asks.

## Rate metrics that punish honesty

Every percentage you publish creates a pressure to keep the denominator small. False-positive rate is the worst offender: analysts resolve ambiguous alerts as benign rather than tuning the rule, because reporting it as a false positive makes the rule look bad and the analyst look slow -- so the false-positive rate flatters broken detection and the signal loss stays invisible. The same mechanism kills remediation KPIs: patch-within-30-days encourages bulk rescans until the finding technically disappears, and teams deprioritize the genuinely hard fix that would blow the deadline. The fixes are structural, not motivational: measure rule precision independently of the rule owner, sample closures for re-review, expire measurement credits on a clock. One metric deserves promotion to first class: time from external threat intelligence to deployed, validated detection. When a novel technique appears in industry reporting, the clock starts, and most SOCs never measure it. The ones that do discover their latency against new tradecraft is quarters, not days, because the path from intelligence report to validated rule crosses backlog triage, engineering time, and a testing regime that may not exist. That metric also exposes organizational structure: if intelligence lives on a different team from detection engineering and communicates through a channel nobody owns, the measurement shows it immediately. The measurement itself needs instrumentation -- the int-to-detection clock is only computable if both timestamps are captured somewhere queryable:

```
# intelligence-to-validated-detection clock (SIEM query sketch)
| search source_type="threat_intel" OR source_type="rule_deploy"
| transaction intel_ref maxspan=unbounded
| eval latency_days = deploy_time - intel_time
| stats p50(latency_days) p90(latency_days) by team_owner
# if the p90 is in quarters, the org chart is the finding
```

## The arithmetic that keeps the numbers honest

Plain math prevents the most common metric lies. Averages versus percentiles: thirty incidents where twenty-eight phishing strings were caught in minutes and two intrusions at 240 hours give a mean of (28 x 0.2 + 2 x 240) / 30, roughly 16.3 hours -- if your dashboard says six, somebody averaged only the small ones. Percentiles force the tail into the room: p90 latency is the number that would have named the 240-hour cases. Small denominators get the same treatment: a false-positive rate from a rule that fired nine times is a percentage of nine, and I annotate any cell under thirty as "directional, not measured." Throughput claims get checked against capacity: if the queue receives 4,000 alerts a week and the roster sustains 2,500 dispositions at realistic minutes-per-alert, the backlog grows by 1,500 weekly by arithmetic alone, and no SLA dashboard changes that -- the growth rate is the honest metric and converts directly into a staffing or tuning request. One timing reality for the intelligence-to-detection clock: the interval is dominated by waits, not work -- a rule that takes four hours to write routinely waits six weeks for the top of the backlog, which is why the metric must be measured end-to-end rather than per-stage, where six-week waits hide between four-hour efforts.

## What actually predicts detection health, and the defender telemetry that proves it

Across the SOC assessments I have led, three things correlated with real detection capability far better than any dashboard: the fraction of detections sourced from threat-informed testing rather than vendor defaults; the speed a novel TTP becomes a validated detection; and the percentage of high-severity alerts producing a written, hypothesis-driven investigation rather than a one-line closure. None are easy to automate, which is why they survive gaming. The telemetry behind them is concrete: alert-to-investigation linkage in the case-management system (an alert with no case note is the one-line-closure signal), purple-team execution records keyed to ATT&CK technique IDs and resulting alert IDs, and the rule-deployment changelog with author and test evidence. A detection-engineering backlog with a track record -- rules written because an adversary used the technique, validated because the test fired -- tells you more in ten minutes than a quarter of SLA charts. From SOC assessments: the strongest indicator I ever saw was a queue where roughly ten percent of high-severity alerts ended in the sentence "requested additional telemetry" -- the analysts were using alerts to discover their own blind spots,.

## Where measurement fails, and how to recover without losing the room

Metric-program failures are visible before they are admitted, and the recovery decides whether the program keeps its authority. **A metric turns red for the first time -- external-discovery share spikes.** You notice when the number crosses anything previously called "healthy." Wrong recovery: quietly widen the definition until the color improves. Right recovery: publish the spike with the incidents that caused it, because a red metric with a story is a working instrument and a green metric with a hidden story is a liability waiting for the postmortem. **The gaming is discovered -- a reason-code distribution shifts overnight.** Wrong recovery: discipline the analyst. Right recovery: redesign the metric; the person who found the lazy path did your tax assessment for free, and punishing them teaches the floor to game more carefully. **The dashboard is beautiful and a real incident still arrived by email.** Wrong recovery: defend the dashboard in the postmortem. Right recovery: let the incident into the denominator -- external-discovery share exists to convert this moment into evidence, and a SOC that argues with its own postmortem has told everyone which numbers matter. **Leadership asks for a single number for the board.** Wrong recovery: hand over the coverage percentage. Right recovery: hand over three -- validated-coverage fraction, external-discovery share, and intelligence-to-detection p90 -- because three unfakeable numbers with one sentence each survive a boardroom better than one number survives a breach.

## The dialectic: the strongest case for SOC metrics, then the attack

State the defense better than the dashboard vendors do. A metrics program is the only mechanism that converts a SOC's work into an improvable system: without numbers you cannot see regression after a tooling change, cannot justify headcount with anything but anecdotes, and cannot tell a tuned-down false-positive storm from genuine quiet. A mature program -- metrics chosen against threat model, computed from validated telemetry, reviewed by someone who does not own the thing measured -- is a genuine control,

The bypass evolution is just Goodhart's tax compounding year over year. Generation one: raw counts -- alert volume, tickets closed -- gamed by the auto-closer within a quarter. Generation four, current: the metrics themselves get productized and the gaming moves into the pipeline -- auto-annotated severities, ML-based deduplication that quietly deletes the hard cases from the denominator. Where does the defense genuinely hold? Where the denominator is exogenous: external-discovery share, intelligence-to-detection latency, and tested-and-missed ledgers all take their denominators from events the SOC does not control, and those have survived every gaming cycle I have watched. The defense holds exactly where the measurement cannot be influenced by the measured -- worth checking before any metric ships.

## End-to-end trace: one alert, from event to published metric

Follow a single artifact: a Kerberoasting alert (T1558.003) from event to the monthly metrics deck.

1. Emission, "activity -> event": a service ticket request with RC4 encryption (4769, type 0x17) lands in the SIEM; the sensor converts wire evidence into a normalized event.
2. Correlation, "event -> alert": the sigma rule fires, severity high, and the alert enters the queue with a rule.id and a timestamp -- what MTTD will later call "detection."
3. Disposition, "alert -> closure record": the analyst triages. If they investigate properly, a case note links the alert to a hypothesis and a verdict; if the queue is red, they close with reason code "benign-duplicate" in forty seconds.
4. Enrichment, "closure -> pipeline record": the nightly job joins alert, closure, and rule metadata into the reporting table. Here the transform decides whether the closure was a false positive, a true positive, or -- the quiet killer -- an unclassified benign.
5. Aggregation, "records -> KPI": the monthly job computes mean time-to-respond over all closures including the forty-second ones.
6. Publication, "KPI -> incentive": the deck ships, the team sees the trend, and next month's dispositions are made by people who now know exactly what the number rewards.

## The same weakness, three tiers of "attacker"

A script kiddie equivalent -- the junior analyst under SLA pressure -- games crudely: bulk closure with a shared reason code, tickets closed in minutes, a false-positive rate that never rises because nothing is labeled a false positive.

An organized gaming effort -- a team lead protecting headcount during a reorg -- is quieter:.

The advanced version has no human gaming at all: the pipeline itself is configured to flatter. Deduplication tuned aggressively "to reduce noise" removes the anomalies an analyst would have chased; severity auto-downgrades buried in an enrichment script; the MTTD query silently filtered to alerts that closed within SLA. Nobody lied to anyone; the measurement layer was simply built by people whose bonus it affects.

## A detection rule for the metrics pipeline itself

The gaming-detection rule I ship for closure abuse, in SPL against the case-management feed:

```spl
index=case_mgmt sourcetype=alert_closure
| bucket _time span=1d
| stats count avg(duration_seconds) as avg_dur
        stdev(duration_seconds) as sd_dur
        values(reason_code) as codes by analyst, _time
| where count > 40 AND avg_dur < 120
| eval verdict = "mass-closure pattern"
```

The false-positive budget: the count threshold will catch a genuinely intense shift -- a phishing campaign where an analyst honestly disposes 50 identical alerts fast. What the budget cannot afford is running it only monthly; gaming tiers adapt inside two weeks.

## What I would hunt next

Three surfaces no metrics framework I have read covers. First, the telemetry layer under the metrics: every KPI inherits the blind spots of the log sources feeding it, and nobody audits the audit trail -- I would hunt for detections whose alert records never reach the case-management join: an alert that fires but never enters the pipeline is undetected in every metric that matters. Second, the reviewer incentive: who computes the metrics, and what happens to them when a number goes red. Third, vendor-side contamination: security platforms now self-report MTTD and coverage from inside their own consoles, and procurement decisions get made on numbers the vendor both generates and benefits from.



The takeaway I will put my name on: your SOC metrics do not measure your defenders -- they measure what you made it rational for your defenders to do. Design the measurement assuming it will be gamed, and let the rest of the numbers stay honest.

## Proof of concept

`v5-poc/soc-metrics-kpi-notes-poc.py` computes the gaming patterns from a plain closure export (CSV): mass closure per analyst-day, reason-code shifts, sub-30 denominators, and a mean that hides the p90 tail.

```
$ python v5-poc/soc-metrics-kpi-notes-poc.py --audit closures.csv
[FLAG] analyst=jdoe  2026-11-04: 47 closures, avg 41s, reason 'benign-duplicate' 100%
[NOTE] total export denominator 57 (< 30): directional, not measured
```

`--selftest` builds the fixture (one honest analyst, one mass-closer, one tiny-denominator rule) and validates all audits offline, including the mean-hides-the-p90 check.

## The lab

`v5-lab/soc-metrics-kpi-notes-lab.yml` runs a one-shot python container that generates the fixture CSV and executes the audit -- no SIEM needed; any case-management export works.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
