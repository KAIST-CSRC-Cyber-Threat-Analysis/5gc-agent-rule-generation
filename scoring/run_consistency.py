"""Consistency of rule generation across two independent runs.

`main` is the run reported in the paper (rules/generated); `second_run` is an
independent run with the same training data and procedure (runs/second_run).

For each run: attempts, attack requests and false alarms, with the baseline
security layer and with the generated rules only. Across the two runs: the number
of evaluation requests on which the two generated rule sets give the same judgment.

    python3 run_consistency.py     -> results/run_consistency.json
"""
import collections, json, os

from common import HERE, generated_rule, hop_rule, species, spec_rule, variant, vis

RUNS = ("main", "second_run")


def main():
    tot = {r: collections.Counter() for r in RUNS}
    per_if = {r: {} for r in RUNS}
    verdict = {r: [] for r in RUNS}; label = []
    for iface, trn, ten, tra, tea in species():
        ev = sorted(tea + ten, key=lambda e: e.get("ts") or 0)
        rows = [vis(e) for e in trn]
        ids = {id(e) for e in tea}
        label += [id(e) in ids for e in ev]
        for r in RUNS:
            s, g, bad = spec_rule(iface), generated_rule(iface, r), hop_rule(iface)
            sc, gc = s.build(rows), g.build(rows)
            c = collections.Counter(); seen = collections.defaultdict(bool); seen_g = collections.defaultdict(bool)
            for e in ev:
                v = vis(e); hg = bool(g.detect(v, gc)); h = hg or bool(bad(v)) or bool(s.detect(v, sc))
                verdict[r].append(hg)
                if id(e) in ids:
                    c["attack_requests"] += 1; c["requests"] += h; c["requests_rules_only"] += hg
                    seen[variant(e)] |= h; seen_g[variant(e)] |= hg
                else:
                    c["false_alarms"] += h; c["false_alarms_rules_only"] += hg
            c["attempts_total"] = len(seen); c["attempts"] = sum(seen.values())
            c["attempts_rules_only"] = sum(seen_g.values())
            tot[r].update(c); per_if[r][iface] = dict(c)
    n, na = len(label), sum(label)
    same = [a == b for a, b in zip(verdict["main"], verdict["second_run"])]
    out = {"runs": {r: {**dict(tot[r]), "per_interface": per_if[r]} for r in RUNS},
           "agreement_generated_rules": {
               "all_requests": f"{sum(same)}/{n}",
               "attack_requests": f"{sum(s for s, l in zip(same, label) if l)}/{na}",
               "normal_requests": f"{sum(s for s, l in zip(same, label) if not l)}/{n - na}"}}
    for r in RUNS:
        t = tot[r]
        print(f"{r:11s} attempts {t['attempts']}/{t['attempts_total']} · requests {t['requests']}/{t['attack_requests']}"
              f" · false alarms {t['false_alarms']} | rules only: {t['attempts_rules_only']}/{t['attempts_total']}"
              f" · {t['requests_rules_only']}/{t['attack_requests']} · {t['false_alarms_rules_only']}")
    print("agreement", out["agreement_generated_rules"])
    os.makedirs(f"{HERE}/results", exist_ok=True)
    json.dump(out, open(f"{HERE}/results/run_consistency.json", "w"), indent=1)


if __name__ == "__main__":
    main()
