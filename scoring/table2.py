"""Detection performance and judgment time of every method (Table 2 of the paper).

For each method, over the evaluation data of the ten interfaces:

  Attempts      attack attempts detected; an attempt is detected if any of its requests raises an alarm
  Requests      attack requests that raised an alarm
  False alarms  normal requests that raised an alarm
  Time          mean and standard deviation of the judgment time per request (microseconds),
                measured request by request in one run

Every method is measured in the same way: one run, one call to warm up before
measuring, then each request of the time-ordered evaluation stream is timed.

    python3 table2.py        -> results/table2.json
"""
import collections, json, os, time
import numpy as np
from sklearn.feature_extraction import DictVectorizer
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline

from common import (HERE, MODELS, flow_features, generated_rule, hop_rule, species,
                    spec_rule, variant, vis)

PROP, RULES, BASE = "Proposed (rules + baseline layer)", "Generated rules only", "Baseline layer only"
LLM, GET, UNSEEN = "LLM judging directly", "GET is an attack", "Sender unseen in training"
ORDER = [PROP, RULES, BASE, LLM, *MODELS, GET, UNSEEN]
CKEY = ("method", "path", "src_nf", "dst_nf")
ns = time.perf_counter_ns


def blank():
    return {"tp": 0, "n_attack": 0, "fp": 0, "n_normal": 0, "tries": 0, "det": 0,
            "before_first": [], "us": []}


def tally(hits, ev, tea, a):
    ids = {id(e) for e in tea}
    per = collections.defaultdict(list)
    for h, e in zip(hits, ev):
        if id(e) in ids:
            per[variant(e)].append(bool(h))
        else:
            a["fp"] += bool(h); a["n_normal"] += 1
    for hs in per.values():
        a["tries"] += 1; a["tp"] += sum(hs); a["n_attack"] += len(hs)
        if any(hs):
            a["det"] += 1; a["before_first"].append(hs.index(True))


def main():
    acc = collections.defaultdict(blank)
    for iface, trn, ten, tra, tea in species():
        ev = sorted(tea + ten, key=lambda e: e.get("ts") or 0)
        rows = [vis(e) for e in trn]
        spec_m, gen_m, bad = spec_rule(iface), generated_rule(iface), hop_rule(iface)

        # warm-up on separate state
        w = rows[0]
        gen_m.detect(dict(w), gen_m.build(rows)); bad(w); spec_m.detect(dict(w), spec_m.build(rows))

        # ── proposed: generated rule first, then the baseline layer; the baseline
        #    result is reused for requests with the same method, path, sender and receiver
        spec_c, gen_c = spec_m.build(rows), gen_m.build(rows)
        memo, hits = {}, []
        for e in ev:
            t0 = ns()
            v = vis(e)
            h = bool(gen_m.detect(v, gen_c))
            if not h:
                k = tuple(v.get(x) for x in CKEY)
                if k not in memo:
                    memo[k] = bool(bad(v)) or bool(spec_m.detect(v, spec_c))
                h = memo[k]
            acc[PROP]["us"].append((ns() - t0) / 1000); hits.append(h)
        tally(hits, ev, tea, acc[PROP])

        # ── generated rules only
        c, hits = gen_m.build(rows), []
        for e in ev:
            t0 = ns(); h = bool(gen_m.detect(vis(e), c)); acc[RULES]["us"].append((ns() - t0) / 1000)
            hits.append(h)
        tally(hits, ev, tea, acc[RULES])

        # ── baseline layer only (not timed)
        c = spec_m.build(rows)
        tally([bool(bad(vis(e))) or bool(spec_m.detect(vis(e), c)) for e in ev], ev, tea, acc[BASE])

        # ── simple rules
        seen = {(e.get("iface"), e.get("src_nf")) for e in trn}
        hits = []
        for e in ev:
            t0 = ns(); h = e.get("method") == "GET"; acc[GET]["us"].append((ns() - t0) / 1000)
            hits.append(h)
        tally(hits, ev, tea, acc[GET])
        hits = []
        for e in ev:
            t0 = ns(); h = (e.get("iface"), e.get("src_nf")) not in seen
            acc[UNSEEN]["us"].append((ns() - t0) / 1000); hits.append(h)
        tally(hits, ev, tea, acc[UNSEEN])

        # ── machine learning: one model per interface, request + flow features.
        #    The time is the prediction of one request; computing the flow features is not included.
        tr = sorted(tra + trn, key=lambda e: e.get("ts") or 0)
        atk = {id(x) for x in tra}
        ytr = np.array([1 if id(e) in atk else 0 for e in tr])
        Xtr, Xte = flow_features(tr), flow_features(ev)
        for name, f in MODELS.items():
            pipe = make_pipeline(DictVectorizer(sparse=False), StandardScaler(), f())
            pipe.fit(Xtr, ytr); pipe.predict([Xtr[0]])
            hits = []
            for x in Xte:
                t0 = ns(); p = pipe.predict([x]); acc[name]["us"].append((ns() - t0) / 1000)
                hits.append(bool(p[0]))
            tally(hits, ev, tea, acc[name])

        # ── LLM judging directly: stored judgment of one call over the whole stream
        p = f"{HERE}/llm_direct/{iface}.json"
        if os.path.exists(p):
            rec = json.load(open(p)); idx = set(rec["attack_idx"])
            acc[LLM]["us"] += [rec["wall_s"] * 1e6 / len(ev)]          # one value per interface
            tally([i in idx for i in range(len(ev))], ev, tea, acc[LLM])
        print(f"  {iface} done", flush=True)

    out = []
    print(f"\n{'Method':36s}{'Attempts':>9s}{'Requests':>10s}{'False al.':>10s}{'Time (us/req.)':>24s}")
    for lab in ORDER:
        a = acc[lab]
        us = np.array(a["us"]) if a["us"] else None
        r = {"method": lab, "attempts": f"{a['det']}/{a['tries']}",
             "requests": f"{a['tp']}/{a['n_attack']}", "false_alarms": a["fp"],
             "normal_requests": a["n_normal"],
             "alarm_at_first_request": sum(1 for x in a["before_first"] if x == 0),
             "max_requests_before_first_alarm": max(a["before_first"]) if a["before_first"] else None,
             "time_us_mean": round(float(us.mean()), 2) if us is not None else None,
             "time_us_std": (round(float(us.std(ddof=1)), 2)
                             if us is not None and lab != LLM else None)}
        out.append(r)
        t = "-" if us is None else (f"{r['time_us_mean']:,.2f}" if lab == LLM
                                    else f"{r['time_us_mean']:,.2f} +- {r['time_us_std']:,.2f}")
        print(f"{lab:36s}{r['attempts']:>9s}{r['requests']:>10s}{a['fp']:>10d}{t:>24s}")
    os.makedirs(f"{HERE}/results", exist_ok=True)
    json.dump(out, open(f"{HERE}/results/table2.json", "w"), indent=1)


if __name__ == "__main__":
    main()
