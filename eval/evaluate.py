#!/usr/bin/env python3
"""
Nexumi evaluation: compare default vs custom rulesets from real test runs.

Inputs
  --runs       CSV: run_id,scenario,ruleset(default|custom),is_attack(1|0),agent,start_utc
  --alerts     one or more Wazuh alerts.json files (JSON lines)
  --scenarios  scenarios.json (expected rule IDs + ATT&CK technique per scenario)
  --rules      nexumi_rules.xml (for technique coverage)

Metrics: detection rate, false positives (benign runs), median time-to-detect, technique coverage.
A run counts as detected if, within --window seconds of start_utc on that agent, an alert fires whose
rule ID is expected for the ruleset OR whose MITRE ID equals the scenario technique.
For the "default" ruleset, custom rule IDs (>=100000) are ignored.
"""
import argparse
import csv
import json
import re
import statistics
from collections import defaultdict
from datetime import datetime, timedelta, timezone


def parse_ts(s):
    s = s.replace("Z", "+00:00")
    s = re.sub(r"([+-]\d\d)(\d\d)$", r"\1:\2", s)
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def load_alerts(paths):
    alerts = []
    for p in paths:
        with open(p) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    a = json.loads(line)
                    a["_ts"] = parse_ts(a["timestamp"])
                    alerts.append(a)
                except (ValueError, KeyError):
                    continue
    return sorted(alerts, key=lambda a: a["_ts"])


def window_alerts(alerts, agent, start, window):
    end = start + timedelta(seconds=window)
    return [a for a in alerts
            if start <= a["_ts"] <= end and a.get("agent", {}).get("name") == agent]


def matches(alert, scenario, ruleset):
    rid = str(alert["rule"]["id"])
    if ruleset == "default" and int(rid) >= 100000:
        return False
    if rid in scenario["expected"].get(ruleset, []):
        return True
    return scenario["technique"] in alert["rule"].get("mitre", {}).get("id", [])


def coverage(rules_path):
    with open(rules_path) as f:
        ids = set(re.findall(r"<id>(T\d{4}(?:\.\d{3})?)</id>", f.read()))
    return sorted(ids)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", required=True)
    ap.add_argument("--alerts", nargs="+", required=True)
    ap.add_argument("--scenarios", default="eval/scenarios.json")
    ap.add_argument("--rules", default="wazuh/rules/nexumi_rules.xml")
    ap.add_argument("--window", type=int, default=120)
    ap.add_argument("--min-level", type=int, default=7, help="alert level counted as a false positive")
    ap.add_argument("--out", default="eval/results.md")
    args = ap.parse_args()

    scenarios = json.load(open(args.scenarios))
    alerts = load_alerts(args.alerts)
    stats = defaultdict(lambda: {"n": 0, "hit": 0, "ttd": []})
    fp = defaultdict(lambda: {"benign_runs": 0, "fp_runs": 0, "fp_alerts": 0})

    for r in csv.DictReader(open(args.runs)):
        start, agent, rs = parse_ts(r["start_utc"]), r["agent"], r["ruleset"]
        got = window_alerts(alerts, agent, start, args.window)
        if r["is_attack"] == "1":
            sc = scenarios[r["scenario"]]
            hits = [a for a in got if matches(a, sc, rs)]
            s = stats[(rs, r["scenario"])]
            s["n"] += 1
            if hits:
                s["hit"] += 1
                s["ttd"].append((hits[0]["_ts"] - start).total_seconds())
        else:
            noisy = [a for a in got if int(a["rule"]["level"]) >= args.min_level
                     and not (rs == "default" and int(a["rule"]["id"]) >= 100000)]
            f = fp[rs]
            f["benign_runs"] += 1
            f["fp_runs"] += 1 if noisy else 0
            f["fp_alerts"] += len(noisy)

    lines = ["# Nexumi evaluation results", "",
             f"Window: {args.window}s | FP threshold: level >= {args.min_level}", "",
             "## Detection", "",
             "| Ruleset | Scenario | Runs | Detected | Detection rate | Median time to detect (s) |",
             "|---|---|---|---|---|---|"]
    for (rs, sc), s in sorted(stats.items()):
        rate = f"{100 * s['hit'] / s['n']:.0f}%"
        med = f"{statistics.median(s['ttd']):.1f}" if s["ttd"] else "-"
        lines.append(f"| {rs} | {sc} | {s['n']} | {s['hit']} | {rate} | {med} |")

    lines += ["", "## False positives (benign runs)", "",
              "| Ruleset | Benign runs | Runs with FP | FP alerts |", "|---|---|---|---|"]
    for rs, f in sorted(fp.items()):
        lines.append(f"| {rs} | {f['benign_runs']} | {f['fp_runs']} | {f['fp_alerts']} |")

    cov = coverage(args.rules)
    lines += ["", "## ATT&CK technique coverage (custom rules)", "",
              f"{len(cov)} techniques: {', '.join(cov)}", ""]
    open(args.out, "w").write("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
