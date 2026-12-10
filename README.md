# SOC metrics: assume your own reporting pipeline is the adversary

Every SOC I have run or assessed has one metric that behaves suspiciously well: MTTD trending down, MTTR trending down, tickets closed, uptime green. My thesis after twelve years of red-teaming blue teams: a SOC metric that never looks bad is not a measurement, it is an output of the incentives you designed. When you attach a KPI to a team, you attach a target, and the team will optimize the target, not the threat. Good metrics have to be designed like security controls -- assume a motivated adversary who, in this case, works inside your own reporting pipeline. Everything below is about building measurements that survive contact with the people they measure.

## The alert-resolution KPI: throughput of a bureaucracy, sold as detection health

The classic failure is the alert-resolution KPI. Analysts close alerts to keep the queue under SLA; the auto-closer or the bulk-resolve-with-same-reason-code pattern does the rest; mean time to respond drops while actual detection capability stays flat. You measured throughput of a bureaucracy and reported it as detection health. The mechanism is worth spelling out because it repeats everywhere: the metric creates a cost for keeping an alert open and no cost for closing it wrongly, so the equilibrium is false closure. The structural fixes: sample analyst closures and re-review them independently; never let one team own both the detection and the metric that judges it; and make the closure reason code a controlled field whose distribution is itself monitored -- a reason code that suddenly dominates is a gaming signal, not a workload signal. I have watched metrics behave themselves for a quarter purely because the person computing them changed, which tells you how much of the variance is incentive rather than capability.

## MTTD is unmeasurable as defined, so everyone measures the wrong thing

Honest truth: you can only compute time-to-detect for incidents you actually detected, which biases the number toward your strong areas. A SOC with great email detection and zero OT visibility reports a beautiful MTTD built entirely from phishing cases; the average hides that an attacker dwelling in the OT network for nine months would never enter the denominator. The trap is that MTTD rewards noisy sensors -- add enough low-value detections that fire early and often, and time-to-detect falls while triage capacity burns. My denominator-honest variant: measure time-to-detect against incidents discovered by any source outside the SOC -- an external report, a law-enforcement call, a red-team finding, a user complaint. That external-discovery rate is the metric that hurts, and it is the one worth trending. If half your serious incidents arrive via a reporter email rather than a rule firing, no amount of MTTD polish changes what you should be working on. The math is also straightforward once stated: external-discovery share is a bounded, hard-to-game fraction, and every point of it is an incident your sensor fleet priced as undetectable.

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

The "tested-and-missed" row is the most valuable cell in the document, because it converts a compliance abstraction into a detection-engineering backlog item. The consequence: coverage becomes a map of where your sensor network is blind rather than a scoreboard. When we ran red-team operations against well-staffed SOCs, the gaps we exploited were never random -- they clustered in exactly the technique cells nobody had ever validated, while the dashboard reported high coverage because a product matrix said so.

## Rate metrics that punish honesty

Every percentage you publish creates a pressure to keep the denominator small. False-positive rate is the worst offender: analysts resolve ambiguous alerts as benign rather than tuning the rule, because reporting the alert as a false positive makes the rule look bad and the analyst look slow -- so the false-positive rate flatters broken detection and the signal loss stays invisible. The same mechanism kills remediation KPIs: patch-within-30-days encourages bulk rescans until the finding technically disappears, and teams deprioritize the genuinely hard fix that would blow the deadline. The fixes are structural, not motivational: measure rule precision independently of the rule owner, sample closures for re-review, expire measurement credits on a clock. And one metric deserves promotion to first class: time from external threat intelligence to deployed, validated detection. When a novel technique appears in industry reporting, the clock starts, and most SOCs never measure it. The ones that do discover their effective latency against new tradecraft is quarters, not days, because the path from an intelligence report to a validated rule crosses backlog triage, engineering time, and a testing regime that may not exist. That metric also exposes organizational structure: if intelligence lives in a different team from detection engineering and communicates through a channel nobody owns, the measurement shows it immediately. A second code block belongs here because the measurement itself needs instrumentation -- the int-to-detection clock is only computable if both timestamps are captured somewhere queryable:

```
# intelligence-to-validated-detection clock (SIEM query sketch)
| search source_type="threat_intel" OR source_type="rule_deploy"
| transaction intel_ref maxspan=unbounded
| eval latency_days = deploy_time - intel_time
| stats p50(latency_days) p90(latency_days) by team_owner
# if the p90 is in quarters, the org chart is the finding
```

## What actually predicts detection health, and the defender telemetry that proves it

Across the SOC assessments I have led, three things correlated with real detection capability far better than any dashboard: the fraction of detections sourced from threat-informed testing rather than vendor defaults; the speed with which a novel TTP becomes a validated detection; and the percentage of high-severity alerts that produce a written, hypothesis-driven investigation rather than a one-line closure. None are easy to automate, which is exactly why they survive gaming. The telemetry identifiers behind them are concrete: alert-to-investigation linkage in the case-management system (an alert with no case note is the one-line-closure signal), purple-team execution records keyed to ATT&CK technique IDs and their resulting alert IDs, and the rule-deployment changelog with author and test evidence. A detection-engineering backlog with a track record -- rules written because an adversary used the technique, validated because the test fired -- tells you more in ten minutes than a quarter of SLA charts. From SOC assessments: the strongest indicator I ever saw was a queue where roughly ten percent of high-severity alerts ended in the sentence "requested additional telemetry" -- the analysts were using alerts to discover their own blind spots, which is the behavior no gaming produces and every healthy SOC has.

The takeaway I will put my name on: your SOC metrics do not measure your defenders -- they measure what you made it rational for your defenders to do. Design the measurement assuming it will be gamed, place the gaming where it costs an adversary, and let the rest of the numbers stay honest.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
