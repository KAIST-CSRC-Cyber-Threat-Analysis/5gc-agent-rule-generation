"""Shared loading, features and models for the scoring scripts.

Data layout expected under DATA (default: ../data, override with the DATA_DIR
environment variable):

    DATA/ATK-<IFACE>-<nn>/train_attack.jsonl      attack requests, training part
    DATA/ATK-<IFACE>-<nn>/test_attack.jsonl       attack requests, evaluation part
    DATA/_normal/*.train.jsonl                    normal requests, training part
    DATA/_normal/*.test.jsonl                     normal requests, evaluation part

One line is one request (see prompts/schema.md). Only requests labelled
`attack_root` are scored as attacks.
"""
import collections, glob, importlib.util, json, os, re, sys

from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DATA = os.environ.get("DATA_DIR", os.path.join(REPO, "data"))
sys.path.insert(0, os.path.join(REPO, "rules", "baseline"))
from deployment import hop_rule                                          # noqa: E402,F401

SEED = 0
INTERFACES = ("N7", "N8", "N10", "N11", "N12", "N15", "N35", "N36", "Nbsf", "Nnrf")

# Fields a rule may read. Labels and identifiers of the collection are never passed.
OBS = ("ts", "iface", "method", "path", "src_nf", "dst_nf", "user_agent", "raw_body")
vis = lambda e: {k: e.get(k) for k in OBS}
load = lambda p: [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
# The attack type of a request (single lookup, enumeration sweep, ...). One attack
# attempt = (interface, attack type): 10 interfaces x 5 types = 50 attempts.
variant = lambda e: (e.get("root_id") or "?").split("@")[0].split("-")[-1]


def species():
    """Yield (interface, train_normal, test_normal, train_attack, test_attack)."""
    for sp in sorted(d for d in os.listdir(DATA) if d.startswith("ATK-")):
        tea = [e for e in load(f"{DATA}/{sp}/test_attack.jsonl") if e.get("label") == "attack_root"]
        if not tea:
            continue
        iface = collections.Counter(e.get("iface") for e in tea).most_common(1)[0][0]
        if iface not in INTERFACES:
            continue
        grab = lambda pat: [e for f in sorted(glob.glob(f"{DATA}/_normal/{pat}"))
                            for e in load(f) if e.get("iface") == iface]
        trn, ten = grab("*.train.jsonl"), grab("*.test.jsonl")
        tra = [e for e in load(f"{DATA}/{sp}/train_attack.jsonl") if e.get("label") == "attack_root"]
        if ten:
            yield iface, trn, ten, tra, tea


def load_rule(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def generated_rule(iface, run="main"):
    p = (f"{REPO}/rules/generated/{iface}/rule.py" if run == "main"
         else f"{REPO}/runs/{run}/{iface}/rule.py")
    return load_rule(p, f"gen_{run}_{iface}")


def spec_rule(iface):
    return load_rule(f"{REPO}/rules/baseline/spec/{iface}/rule.py", f"spec_{iface}")


# ── machine-learning baselines: one model per interface ──────────────────────
MODELS = {
    "Logistic regression": lambda: LogisticRegression(max_iter=4000, class_weight="balanced"),
    "Multilayer perceptron": lambda: MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=600,
                                                   random_state=SEED),
    "Random forest": lambda: RandomForestClassifier(n_estimators=300, random_state=SEED,
                                                    class_weight="balanced", n_jobs=-1),
    "Decision tree": lambda: DecisionTreeClassifier(max_depth=5, random_state=SEED,
                                                    class_weight="balanced"),
}

_UID = re.compile(r"/(imsi-[^/?]+|suci-[^/?]+|nai-[^/?]+|msisdn-[^/?]+)")
W60, W15 = 60_000, 15_000


def shape(path):
    return re.sub(r"imsi-\d+|\d{5,}|[0-9a-f]{8,}", "<id>", (path or "").split("?")[0])[:80]


def uid(path):
    m = _UID.search(path or "")
    return m.group(1) if m else None


def request_features(e):
    """Nine features of a single request."""
    path = e.get("path") or ""
    q = path.split("?")[1] if "?" in path else ""
    return {"method": e.get("method") or "?", "src_nf": e.get("src_nf") or "?",
            "dst_nf": e.get("dst_nf") or "?", "user_agent": e.get("user_agent") or "?",
            "path_shape": shape(path), "path_depth": path.count("/"),
            "has_query": 1 if q else 0, "n_query": q.count("&") + 1 if q else 0,
            "has_body": 1 if e.get("raw_body") else 0}


def flow_features(stream):
    """Request features plus eight flow features computed causally over a time-ordered stream."""
    out, trail = [], collections.deque()     # (ts, subscriber, shape, method)
    last_ts, last_uid_ts = None, {}
    for e in stream:
        ts = e.get("ts") or 0
        u, sh = uid(e.get("path")), shape(e.get("path"))
        while trail and ts - trail[0][0] > W60:
            trail.popleft()
        f = request_features(e)
        f.update({
            "dt_prev": (ts - last_ts) if last_ts is not None else -1,
            "dt_same_uid": (ts - last_uid_ts[u]) if (u and u in last_uid_ts) else -1,
            "n_60s": len(trail),
            "n_uid_60s": len({t[1] for t in trail if t[1]}),
            "n_same_shape_60s": sum(1 for t in trail if t[2] == sh),
            "n_shapes_uid_60s": len({t[2] for t in trail if t[1] == u}) if u else 0,
            "write_same_uid_15s": int(any(t[1] == u and t[3] != "GET" and ts - t[0] <= W15
                                          for t in trail)) if u else 0,
            "write_same_uid_60s": int(any(t[1] == u and t[3] != "GET" for t in trail)) if u else 0,
        })
        out.append(f)
        trail.append((ts, u, sh, e.get("method")))
        last_ts = ts
        if u:
            last_uid_ts[u] = ts
    return out
