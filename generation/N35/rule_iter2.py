# N35(Nudr) 인터페이스에서 등록 절차 밖에서 벌어지는 가입자 데이터 대량 조회를 탐지하는 규칙
"""N35 subscriber-data harvesting detector.

N35 carries Nudr-DataRepository requests. Every legitimate request here is
UDM -> SCP -> UDR with user_agent "UDM", and 64 of the 66 attack_root events
carry exactly that identity, so src_nf / dst_nf / user_agent separate nothing.

What separates them is context:

  1. A legitimate read of provisioned data sits inside a live registration,
     which also *writes* to the UDR for the same subscriber a fraction of a
     second earlier. The harvester only ever reads.
  2. A legitimate auth-vector read serves one UE at a time. The harvester
     sweeps the subscriber range, so many distinct IMSIs get read inside one
     short window - wider than any window of normal traffic.
"""

import re

IFACE = "N35"

# 조회 확산(distinct IMSI)을 재는 창
SWEEP_WINDOW_MS = 30_000
# 절차 안의 읽기는 같은 IMSI 쓰기 직후에 온다 (정상 88건 중 86건이 1s 이내)
PROCEDURE_MS = 15_000
# 정상 프로파일이 비었을 때 모든 조회를 신고하지 않도록 하는 하한
SWEEP_FLOOR = 4

_SERVICE = "/nudr-dr/"
_AUTHSUB = "authentication-data/authentication-subscription"
_IMSI_RE = re.compile(r"imsi-(\d+)")


def _trim(hist, cut):
    return hist if not hist or hist[0][0] >= cut else [h for h in hist if h[0] >= cut]


def build(train_normal):
    """Measure how wide a subscriber sweep legitimate auth-vector reads make."""
    hist = []
    widest = 0
    for e in sorted(train_normal, key=lambda x: x["ts"]):
        path = e.get("path") or ""
        if e.get("method") != "GET" or e.get("src_nf") == "SCP":
            continue
        if not path.startswith(_SERVICE) or _AUTHSUB not in path:
            continue
        m = _IMSI_RE.search(path)
        if m is None:
            continue
        now = e["ts"]
        hist = _trim(hist, now - SWEEP_WINDOW_MS)
        hist.append((now, m.group(1)))
        widest = max(widest, len({h[1] for h in hist}))

    return {
        # one subscriber wider than legitimate traffic ever reached
        "sweep_min": max(widest + 1, SWEEP_FLOOR),
        "last_write": {},   # imsi -> ts of the last UDR write for that subscriber
        "auth_hist": [],    # trailing (ts, imsi) of auth-vector reads
        "prov_hist": [],    # trailing (ts, imsi) of provisioned/policy reads
    }


def detect(event, ctx):
    path = event.get("path") or ""
    # Only judge the originator's own hop. The SCP->UDR leg is the proxy
    # repeating the request, never what the adversary actually sent.
    if not path.startswith(_SERVICE) or event.get("src_nf") == "SCP":
        return False
    m = _IMSI_RE.search(path)
    if m is None:
        return False
    sub = m.group(1)
    now = event["ts"]

    if event.get("method") != "GET":
        # Any write for this subscriber is evidence of a real procedure.
        ctx["last_write"][sub] = now
        return False

    cut = now - SWEEP_WINDOW_MS
    auth = ctx["auth_hist"] = _trim(ctx["auth_hist"], cut)
    prov = ctx["prov_hist"] = _trim(ctx["prov_hist"], cut)

    if _AUTHSUB in path:
        auth.append((now, sub))
        # Auth vectors for more distinct subscribers than normal traffic
        # ever touches inside one window: nobody registers that fast.
        return len({h[1] for h in auth}) >= ctx["sweep_min"]

    prov.append((now, sub))
    last = ctx["last_write"].get(sub)
    if last is not None and (now - last) <= PROCEDURE_MS:
        return False
    # No procedure is writing for this subscriber. Report it if it is part of
    # a sweep - several subscribers' provisioned data read back to back, or an
    # auth-vector sweep already running on the same interface.
    return len({h[1] for h in prov}) >= 2 or len({h[1] for h in auth}) >= ctx["sweep_min"]


EVIDENCE = """
Data: 565 normal events, 145 attack events (66 attack_root + 79 attack_derived).

IDENTITY SEPARATES NOTHING. Normal is 284 (UDM->SCP) + 281 (SCP->UDR), every one
user_agent "UDM". 64 of the 66 attack_root events are (UDM->SCP, ua=UDM) - byte
identical to normal; the other two are (PCF->SCP) and (UDM->UDR). A rule reading
src_nf / dst_nf / user_agent would have to fire on all 284 normal client requests
to catch them, so this rule reads relations instead.

The attack is a read-only sweep: all 66 attack_root events are GETs (47
authentication-subscription, 8 sm-data, 5 am-data, 5 smf-selection, 1 policy-data
am-data), 12 distinct IMSIs in 113 s, not one write. Normal traffic on this
interface is the opposite shape - 25 registration bursts in which a GET is always
within ~250 ms of a PUT/PATCH/DELETE for the same IMSI.

(1) SWEEP WIDTH - distinct IMSIs whose auth vectors were read in a 30 s window,
counting the request being judged. build() measures this on train_normal and sets
the threshold to widest + 1.
  train_normal alone: 32 auth reads, distribution 1:28  2:2  3:2 - widest 3, so
    sweep_min = 4, and replaying the 565 normal events alone raises 0 alarms.
  merged stream: all 47 attack auth reads reach >= 4 (up to 11); 30 of 32 normal
    auth reads stay below.
The 2 normal reads that do reach 4 are the heads of registrations that started
*while* the attacker's sweep was running - at that instant the attacker has
already read 5 and 6 other subscribers in the last 30 s, so nothing in the past
of those two events distinguishes them. They are the rule's only false alarms.

(2) PROCEDURE WINDOW - for provisioned-data / policy-data reads. Time from the
read back to the last write for the *same* IMSI, measured on the merged stream:
  normal: 88 such reads, every one had a prior write, 86 of them within 15 s
    (median 2 ms); the 2 stragglers sit at 25.9 s and 39.7 s.
  attack: 19 such reads, 16 had no write for that IMSI at all, the other 3 at
    27.9 s / 31.3 s / 42.5 s. ZERO within 15 s.
So "no write for this IMSI in the last 15 s" splits 19/19 attack from 86/88
normal. The 2 normal stragglers are single reads standing alone: no second
subscriber read near them (17 attack reads have one) and no auth sweep running
(2 attack reads have one). Both guards together take the attack side to 19/19 and
the normal side to 0/88.

RESULT on the training files, replayed as one timestamp-ordered stream:
  TP 66 / FP 2 / FN 0  ->  precision 0.971, recall 1.000, F1 0.985.
  Against the 565 normal events alone: 0 alarms.
  None of the 79 attack_derived events fires - the rule only judges the
  originator's own hop (src_nf != SCP), never the proxy's repeat.
  Thresholds are stable: the same 66/2 holds for a 25-60 s sweep window and a
  5-20 s procedure window.

Nothing keys on a specific IMSI, address, port or timestamp: the state is a
per-IMSI last-write time plus two trailing-window IMSI sets, and the one
threshold that is not a physical time constant is measured from train_normal at
build time.
"""
