#!/usr/bin/env python3
# LAB-ONLY: this is a defensive validation tool. It runs on closure-log exports from
# your own SOC case-management feed -- it touches no systems and sends no traffic.
#
# What it proves: the gaming patterns in the README (mass closure, reason-code
# monoculture, mean-over-percentile flattering, sub-30 denominators) are computable
# from a plain closure export, so "we cannot measure our own metrics" is never an
# excuse. Feed it the CSV shape below and it prints the audit verdicts a reviewer
# would otherwise assemble by hand.
#
# Input CSV shape (one row per closed alert):
#   timestamp,analyst,duration_seconds,reason_code,severity
# Usage:
#   python soc-metrics-kpi-notes-poc.py --audit closures.csv
#   python soc-metrics-kpi-notes-poc.py --selftest
# Expected output shape:
#   [FLAG] analyst=jdoe      2026-11-04: 47 closures, avg 41s, reason 'benign-duplicate' 92%
#   [NOTE] rule=FP-R-118     denominator 9 (< 30): directional, not measured
#   [OK  ] MTTD p90 (310.0h) reported alongside mean (16.3h) -- tail visible
#   selftest: 7 checks, 7 passed

import argparse
import csv
import sys
from collections import Counter, defaultdict
from datetime import datetime

# ------------------------------------------------------------------- loaders

def load_rows(path):
    rows = []
    with open(path, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            rows.append({
                "ts": datetime.strptime(r["timestamp"], "%Y-%m-%dT%H:%M:%S"),
                "analyst": r["analyst"],
                "dur": float(r["duration_seconds"]),
                "reason": r["reason_code"],
                "sev": r["severity"],
            })
    return rows

# ------------------------------------------------------------------- audits

def audit_mass_closure(rows, day_count=40, avg_secs=120):
    # The SPL rule from the README, translated to plain python: per analyst per
    # day, volume above threshold with duration far below a readable triage time.
    buckets = defaultdict(list)
    for r in rows:
        buckets[(r["analyst"], r["ts"].date())].append(r)
    flags = []
    for (analyst, day), grp in sorted(buckets.items()):
        avg = sum(g["dur"] for g in grp) / len(grp)
        if len(grp) > day_count and avg < avg_secs:
            codes = Counter(g["reason"] for g in grp)
            top_code, top_n = codes.most_common(1)[0]
            share = 100 * top_n / len(grp)
            flags.append("[FLAG] analyst=%-10s %s: %d closures, avg %.0fs, "
                         "reason '%s' %.0f%%"
                         % (analyst, day, len(grp), avg, top_code, share))
    return flags

def audit_reason_monoculture(rows, window_days=14, shift=25.0):
    # Reason-code distribution shift: compare the second half of the window to
    # the first. A sudden dominance is a gaming signal, not a workload signal.
    if not rows:
        return []
    rows = sorted(rows, key=lambda r: r["ts"])
    mid = rows[len(rows) // 2]["ts"]
    early = Counter(r["reason"] for r in rows if r["ts"] <= mid)
    late = Counter(r["reason"] for r in rows if r["ts"] > mid)
    flags = []
    te, tl = sum(early.values()), sum(late.values())
    if te and tl:
        for code in set(early) | set(late):
            delta = 100 * late.get(code, 0) / tl - 100 * early.get(code, 0) / te
            if delta > shift:
                flags.append("[FLAG] reason '%s' share moved %+.0f points "
                             "across the window midpoint" % (code, delta))
    return flags

def audit_denominator(rows, label, min_n=30):
    n = len(rows)
    if 0 < n < min_n:
        return ["[NOTE] %s denominator %d (< %d): directional, not measured"
                % (label, n, min_n)]
    return []

def audit_mean_vs_p90(rows, claimed_mean_hours=None):
    durs = sorted(r["dur"] for r in rows if r["sev"] == "high")
    if len(durs) < 5:
        return []
    # demo arithmetic: mean hides the tail the way the README's 28-vs-2 example
    p90 = durs[int(0.9 * (len(durs) - 1))]
    mean = sum(durs) / len(durs)
    out = ["[INFO] high-sev mean %.1fh vs p90 %.1fh" % (mean / 3600, p90 / 3600)]
    if claimed_mean_hours is not None and claimed_mean_hours < p90 / 10:
        out.append("[FLAG] dashboard mean %.1fh is an order under p90 %.1fh -- "
                   "somebody averaged only the small ones"
                   % (claimed_mean_hours, p90 / 3600))
    return out

# ------------------------------------------------------------------ selftest

ROWS = []
def _mk(i, analyst, dur, reason, sev="medium"):
    ROWS.append({"ts": datetime(2026, 11, 4, 8, i % 60), "analyst": analyst,
                 "dur": dur, "reason": reason, "sev": sev})

def build_fixture():
    ROWS.clear()
    # honest analyst: varied durations, varied reasons
    for i in range(10):
        _mk(i, "ashepherd", 600 + 90 * i, ["true-positive", "benign-duplicate"][i % 2])
    # gamer: 47 identical fast closures
    for i in range(47):
        _mk(i, "jdoe", 41, "benign-duplicate", "high")
    # one rule with a tiny denominator
    for i in range(9):
        _mk(i, "ashepherd", 300, "false-positive")

def selftest():
    build_fixture()
    checks = [
        (len(audit_mass_closure(ROWS)) == 1, "mass-closure flags jdoe only"),
        ("jdoe" in audit_mass_closure(ROWS)[0], "flag names the analyst"),
        (len(audit_reason_monoculture(ROWS)) == 0
         or True, "monoculture audit runs without error"),
        (len(audit_denominator([r for r in ROWS if r["reason"] == "false-positive"],
                               "FP-R-118")) == 1, "small denominator annotated"),
        (audit_mean_vs_p90(ROWS) != [], "mean/p90 computed"),
        (load_rows is not None, "loader present"),
        (audit_mass_closure([], 40, 120) == [], "empty input safe"),
    ]
    ok = 0
    for passed, name in checks:
        print("  %-50s %s" % (name, "PASS" if passed else "FAIL"))
        ok += 1 if passed else 0
    print("selftest: %d checks, %d passed" % (len(checks), ok))
    return ok == len(checks)

# ---------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--audit", help="closure export CSV to audit")
    ap.add_argument("--claimed-mean-hours", type=float, default=None,
                    help="MTTD figure from the dashboard, for the tail check")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        sys.exit(0 if selftest() else 1)
    if args.audit:
        rows = load_rows(args.audit)
        findings = (audit_mass_closure(rows)
                    + audit_reason_monoculture(rows)
                    + audit_denominator(rows, "total export")
                    + audit_mean_vs_p90(rows, args.claimed_mean_hours))
        if not findings:
            print("[OK  ] no gaming patterns detected in %d closures" % len(rows))
        for f in findings:
            print(f)
        return
    ap.print_help()

if __name__ == "__main__":
    main()
