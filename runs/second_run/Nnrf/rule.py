# Nnrf 인터페이스에서 NRF 레지스트리 열거/정찰을 탐지하는 침입 탐지 규칙
"""Nnrf intrusion-detection rule.

The attack on this interface is NF reconnaissance against the NRF: reading the NF
profile registry and enumerating the topology with discovery queries. The adversary
reaches the NRF through the SCP and labels itself with legitimate NF names, so no
identity field separates it. What separates it is behaviour:

  profile reads (GET /nnrf-nfm/...)
    N1  the read arrives over a route that never performs profile reads
    N2  the same sender re-reads the same resource

  discovery (GET /nnrf-disc/...)
    D1  requester-nf-type is absent
    D2  the same sender re-queries the same target NF type back to back
    D3  the requester asks for an NF type it never consumes
    D4  the requester is an NF that never performs discovery at all
    D5  the request loops back on itself (src_nf == dst_nf)

`user_agent` is never read. `src_nf`/`dst_nf` are read only as a route shape, never
as an authorisation.
"""

import re

IFACE = "Nnrf"

# 같은 sender 가 같은 NF 종류를 다시 조회하기까지 정상 트래픽은 157초 이상 둔다
DISC_REPEAT_WINDOW_MS = 10_000
# 정상 트래픽에서 같은 nnrf-nfm GET 경로가 반복되는 최단 간격은 61,335초다
NFM_REPEAT_WINDOW_MS = 300_000

_QUERY_RE = {}


def _qparam(path, key):
    """Read one query parameter out of a request path."""
    if not path:
        return None
    rx = _QUERY_RE.get(key)
    if rx is None:
        rx = _QUERY_RE[key] = re.compile(r"[?&]" + re.escape(key) + r"=([^&]*)")
    m = rx.search(path)
    return m.group(1) if m else None


def _is_nfm_get(event):
    path = event.get("path") or ""
    return event.get("method") == "GET" and path.startswith("/nnrf-nfm/")


def _is_disc(event):
    return (event.get("path") or "").startswith("/nnrf-disc/")


def build(train_normal):
    """Profile legitimate NRF usage from the normal traffic."""
    nfm_get_routes = set()   # (src_nf, dst_nf) pairs that read the profile registry
    nfm_get_readers = set()  # src_nf values that read it, over any route
    disc_relations = set()   # (requester-nf-type, target-nf-type) pairs
    disc_requesters = set()  # requester-nf-type values that perform discovery

    for e in train_normal:
        if _is_nfm_get(e):
            nfm_get_routes.add((e.get("src_nf"), e.get("dst_nf")))
            nfm_get_readers.add(e.get("src_nf"))
        elif _is_disc(e):
            requester = _qparam(e.get("path"), "requester-nf-type")
            disc_relations.add((requester, _qparam(e.get("path"), "target-nf-type")))
            if requester is not None:
                disc_requesters.add(requester)

    return {
        "nfm_get_routes": nfm_get_routes,
        "nfm_get_readers": nfm_get_readers,
        "disc_relations": disc_relations,
        "disc_requesters": disc_requesters,
        # per-event state carried across detect() calls
        "nfm_last": {},   # (src_nf, path) -> ts of the previous identical read
        "disc_last": {},  # src_nf -> (target-nf-type, ts) of its previous query
    }


def detect(event, ctx):
    if event.get("iface") != IFACE:
        return False

    ts = event.get("ts") or 0
    path = event.get("path") or ""
    src = event.get("src_nf")

    # ---- NF profile registry reads -------------------------------------------
    if _is_nfm_get(event):
        key = (src, path)
        prev = ctx["nfm_last"].get(key)
        ctx["nfm_last"][key] = ts

        # N1. 정상 트래픽에서 프로파일을 읽는 주체/경로가 아니다.
        #     경로 쌍이 처음 보는 것이더라도, 그 NF 가 정상에서 읽기를 수행한 적이
        #     있다면 (예: 프록시를 경유하도록 바뀐 경우) 통과시킨다.
        if ((src, event.get("dst_nf")) not in ctx["nfm_get_routes"]
                and src not in ctx["nfm_get_readers"]):
            return True

        # N2. 같은 주체가 같은 자원을 다시 읽는다.
        if prev is not None and ts - prev <= NFM_REPEAT_WINDOW_MS:
            return True
        return False

    # ---- NF discovery --------------------------------------------------------
    if _is_disc(event):
        requester = _qparam(path, "requester-nf-type")
        target = _qparam(path, "target-nf-type")
        prev = ctx["disc_last"].get(src)
        ctx["disc_last"][src] = (target, ts)

        # D1. requester-nf-type 이 없다. 정상 조회는 61건 모두 이 값을 채운다.
        if requester is None:
            return True

        # D2. 같은 주체가 같은 NF 종류를 연달아 다시 조회한다.
        #     프록시가 대신 수행하는 조회(requester-nf-type=SCP)는 전달 요청마다
        #     한 번씩 발생하므로 정당하게 반복될 수 있어 제외한다.
        if (requester != "SCP" and target is not None
                and prev is not None and prev[0] == target
                and ts - prev[1] <= DISC_REPEAT_WINDOW_MS):
            return True

        # D3/D4. 소비한 적 없는 NF 종류를 찾거나, 애초에 조회를 하지 않는 NF 다.
        if requester not in ctx["disc_requesters"]:
            return True
        if (requester, target) not in ctx["disc_relations"]:
            return True

        # D5. 발신과 수신이 같은 되돌이 경로.
        if src is not None and src == event.get("dst_nf"):
            return True
        return False

    return False


EVIDENCE = """
Training data: 173 attack events (63 `attack_root`, 110 `attack_derived`) and 500 normal
events, all on Nnrf. All counts below were computed from those two files.

THE NEGATIVE RESULT FIRST. Identity separates nothing here, as the deployment warns.
The triple (src_nf=AMF, dst_nf=SCP, user_agent=AMF) occurs 42 times in normal traffic
and 57 times among the 63 attack_root events. Every attack_root user_agent is drawn from
the set normal traffic already uses. This rule never reads `user_agent`, and reads
`src_nf`/`dst_nf` only as a route shape.

WHAT THE INTERFACE LOOKS LIKE. The 500 normal events are 426 nnrf-nfm writes
(284 POST, 74 PATCH, 68 PUT -- registration and heartbeat, which do traverse the SCP),
61 nnrf-disc GETs, and 13 nnrf-nfm GETs. The 63 attack_root events are only reads:
45 nnrf-nfm GET and 18 nnrf-disc GET. The adversary writes nothing.

--- PROFILE REGISTRY READS: 45 of 63 attack_root events ---

N1. Route that never reads profiles.  [claims 45 of 45]
    All 13 normal nnrf-nfm GETs are UDM -> NRF, sent straight to the NRF, and they are
    one single sweep: a `?limit=200` listing followed by 11 distinct instance reads at
    ~60ms spacing. UDM is the only NF that reads the registry in 500 normal events.
    All 45 attack reads come from AMF -- 44 as AMF -> SCP, 1 as AMF -> NRF -- and AMF
    reads the registry 0 times in normal traffic.
    The check is deliberately looser than an exact route match: an event passes if its
    (src_nf, dst_nf) pair was seen reading, OR if its src_nf was seen reading over any
    route. So if held-out normal traffic routes UDM's reads through the proxy instead,
    the rule does not fire on them. This softening costs no recall here, because no
    attack read claims to come from UDM.

N2. Same sender re-reads the same resource.  [claims 34 of 45 on its own]
    The legitimate UDM sweep reads each of its 12 paths exactly once. The only path that
    appears twice in all of normal traffic is `?limit=200`, and its two occurrences are
    61,335 seconds apart -- two separate capture sessions. Inside any window from 120s
    to 600s, normal repeats = 0.
    The attacker re-reads: 11 distinct paths across 45 requests, individual instance ids
    fetched up to 7 times each, all inside ~99 seconds. 34 of the 45 are a second-or-later
    fetch within 300s.
    This clause is redundant with N1 on this data and fires zero extra times. It is kept
    because it is the one that survives the obvious evasion the deployment invites: an
    adversary claiming src_nf=UDM and going direct to the NRF passes N1 completely, but
    still re-reads resources a real UDM sweep touches once.

--- DISCOVERY: 18 of 63 attack_root events, all 18 caught ---

Normal discovery, counted on the 61 normal nnrf-disc GETs: 8 distinct
(requester-nf-type, target-nf-type) relations -- AMF->AUSF, AMF->PCF, AMF->UDM,
PCF->BSF, SCP->UDM, SMF->AMF, SMF->PCF, UDM->UDR -- from 5 requester types
(AMF, PCF, SCP, SMF, UDM). Clauses apply in the order `detect` tests them.

D1. requester-nf-type absent.  [claims 4]
    0 of 61 normal queries omit it. 4 of 18 attack queries do
    (`?target-nf-type=UDM` with nothing else).

D2. Back-to-back re-query of the same target NF type by the same sender, within 10s,
    excluding requester-nf-type=SCP.  [claims 4 more]
    This is the clearest relational contrast in the data. The normal AMF issues
    AUSF, UDM, PCF, AUSF, UDM, PCF at ~1.13s spacing -- it rotates, and never repeats a
    target consecutively. The attacking AMF issues UDM eight times in a row at ~1.1s
    spacing. Across all 61 normal queries there are exactly 3 same-sender same-target
    consecutive pairs: one at a 2209ms gap that is the proxy's own delegated lookup
    (src_nf=None, requester-nf-type=SCP -- excluded by the requester guard, since a
    delegated lookup happens once per forwarded request and may legitimately repeat),
    and two at gaps of 157,260ms and 275,159ms. The 10s window sits 15x below the
    nearest real normal pair and better than 2x above the widest gap the attacker leaves
    (its gaps are 1131, 4496, 1144, 1201, 1175, 1135, 1128 ms).
    Note this clause is what still works when the attacker rotates its claimed identity:
    during the UDM sweep it switches src_nf between AMF, SCP and UDR, but the target it
    keeps asking for does not change.

D3/D4. Requester asks for an NF type it never consumes, or never performs discovery.
    [claims 9 more]
    D4 (requester type absent from the normal requester set) is the stronger of the two
    and fires on the UDR->UDM query -- UDR appears in normal traffic only as a discovery
    *target*, never as a requester. D3 (relation outside the 8 seen) fires on AMF->BSF,
    AMF->UPF, AMF->UDR, SMF->UDR, SMF->UPF, SMF->BSF. These are not merely unseen, they
    are implausible consumer/producer pairs: an AMF has no reason to locate a BSF or a
    UPF. UPF is discovered 0 times over Nnrf in normal traffic.
    Split precisely: D4 alone accounts for 1 of the 9 (UDR->UDM); D3 alone accounts
    for the other 8. D3 is the most sample-limited clause in the rule -- 8 relations
    learned from 61 queries -- and is the one most likely to fire on a legitimate
    relation that is simply absent from this capture. It is kept because dropping it
    costs 8 of the 18 discovery detections, which is the larger risk of the two.

D5. Loopback route, src_nf == dst_nf.  [claims the last 1]
    The SCP -> SCP query. This shape occurs 0 times in 500 normal events. Worth noting:
    normal traffic contains a query at that same millisecond with the same path but
    src_nf=None -- the proxy's own lookup has no upstream sender on the wire, while the
    forged one names SCP as its sender. Only the route shape separates the two; no
    identity field does.

MEASURED RESULT, replaying all 673 events in timestamp order through build() + detect(),
with every event reduced to the eight fields the scorer passes:
    TP=63  FP=0  FN=0  TN=500    precision=1.000  recall=1.000  F1=1.000
The same numbers hold when normal and attack are streamed separately (0 of 500 on normal
alone, 63 of 63 on attack alone), so nothing depends on the two being interleaved.
No clause tests a subscriber id, an instance uuid, a timestamp or a port; every threshold
is a window length, and every learned set is built by build() from the normal traffic.

EVASION MARGIN, measured by replaying the attack with its identity fields rewritten:
  - relabel every profile read as UDM -> NRF, the one route normal traffic uses, and
    N1 goes silent -- N2 still catches 34 of 45 on the re-reads alone.
  - rotate src_nf across AMF/SMF/PCF/UDM on every discovery query, which defeats D2's
    per-sender memory entirely, and D1/D3/D4 still catch 15 of 18.
Neither evasion changes the false-positive count, because both backstops fire 0 times
on the 500 normal events.
"""
