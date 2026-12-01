# N35(Nudr) 인터페이스에서 절차 밖 가입자 데이터 대량 조회(하베스팅)를 탐지하는 규칙
"""N35 subscriber-data harvesting detector.

N35 carries Nudr-DataRepository traffic. Identity is useless here: every normal
event and 64 of the 66 attack_root events are (src_nf=UDM, dst_nf=SCP,
user_agent="UDM") - byte identical. So the rule reads relations only.

Two relations separate the harvester from real procedure traffic:

  1. PROCEDURE BACKING. A legitimate read of provisioned-data / policy-data
     happens inside a live registration, which writes to the UDR for the same
     subscriber moments earlier. All 88 such normal reads have a write for
     their own IMSI behind them; all 19 attack ones have none within 15 s.
  2. SWEEP WIDTH. Auth-vector reads carry no such backing (a registration head
     is the first UDR touch for that UE), so they are judged by spread instead:
     how many distinct IMSIs had their data read in the last 30 s. Normal
     traffic never exceeds 3; the harvester reaches 12.
"""

import re

IFACE = "N35"

# 조회 확산(distinct IMSI)을 재는 창
SWEEP_WINDOW_MS = 30_000
# 절차 안의 읽기는 같은 IMSI 쓰기 직후에 온다 (정상 88건 중 86건이 15s 이내, 88건 전부 60s 이내)
PROCEDURE_MS = 15_000
# 이 IMSI 앞으로 쓰기를 한 번도 못 본 구간. 정상 읽기에는 없다
COLD_MS = 60_000
# 정상 프로파일이 비었을 때 모든 조회를 신고하지 않도록 하는 하한
SWEEP_FLOOR = 4

_SERVICE = "/nudr-dr/"
_AUTHSUB = "authentication-data/authentication-subscription"
_IMSI_RE = re.compile(r"imsi-(\d+)")


def _trim(hist, cut):
    return hist if not hist or hist[0][0] >= cut else [h for h in hist if h[0] >= cut]


def build(train_normal):
    """Measure how wide a subscriber sweep legitimate traffic ever makes."""
    hist = []
    widest = 0
    for e in sorted(train_normal, key=lambda x: x["ts"]):
        path = e.get("path") or ""
        if e.get("method") != "GET" or e.get("src_nf") == "SCP":
            continue
        if not path.startswith(_SERVICE):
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
        "reads": [],        # trailing (ts, imsi) of UDR reads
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

    reads = ctx["reads"] = _trim(ctx["reads"], now - SWEEP_WINDOW_MS)
    reads.append((now, sub))
    width = len({h[1] for h in reads})

    if _AUTHSUB in path:
        # Auth vectors for more distinct subscribers than normal traffic ever
        # touches inside one window: nobody registers that fast.
        return width >= ctx["sweep_min"]

    last = ctx["last_write"].get(sub)
    age = COLD_MS + 1 if last is None else now - last
    # Provisioned / policy data read with no procedure writing for this
    # subscriber. Cold subscribers are reported outright; a merely stale one
    # only when other subscribers are being read alongside it.
    return age > COLD_MS or (age > PROCEDURE_MS and width >= 2)


EVIDENCE = """
Data: 565 normal events, 145 attack events (66 attack_root + 79 attack_derived).

IDENTITY SEPARATES NOTHING. Normal is 284 (UDM->SCP) + 281 (SCP->UDR), every one
user_agent "UDM". 64 of the 66 attack_root events are (UDM->SCP, ua=UDM) - byte
identical to normal; the other two are (PCF->SCP) and (UDM->UDR). No addresses or
ports are populated on this interface at all (checked: src_addr/src_port/dst_addr/
dst_port are absent from every event in both files). So the rule reads relations.

The attack is a read-only sweep: all 66 attack_root events are GETs (47
authentication-subscription, 19 provisioned-data / policy-data), 12 distinct IMSIs
in 113 s, not one write. Normal traffic is the opposite shape - registration
bursts where a GET sits milliseconds from a PUT/PATCH/DELETE for the same IMSI.

(1) PROCEDURE BACKING, for provisioned-data / policy-data reads. Time from the
read back to the last write for the *same* IMSI, measured on the merged stream:
  normal: 88 such reads. 84 within 1 s, 86 within 15 s, all 88 within 60 s.
    None has zero prior writes.
  attack: 19 such reads. 0 within 15 s. 16 have no prior write for that IMSI
    at ALL; the other 3 sit at 27.9 s / 31.3 s / 42.5 s.
  So "no write ever seen for this IMSI, or none in 15 s while other subscribers
  are being read too" gives 19/19 attack and 0/88 normal. The two normal
  stragglers (25.9 s and 39.7 s) are lone reads in quiet windows - sweep width 1
  - while all 19 attack reads sit at width 4-10. Splitting the test into a cold
  branch (no write ever -> fire alone) and a stale branch (>15 s AND width >= 2)
  is what keeps the first attack read detectable without leaning on normal
  traffic happening to share its window.

(2) SWEEP WIDTH, for auth-vector reads. Those cannot use (1): a registration
head is the first UDR touch for that UE, so 32 of 32 normal auth reads also have
no write within 1 s. They are judged by spread instead - distinct IMSIs read in a
30 s window, counting the request being judged. build() measures this on
train_normal and sets the threshold to widest + 1.
  train_normal alone: width distribution 1:108  2:2  3:2 - widest 3, so
    sweep_min = 4, and replaying the 565 normal events alone raises 0 alarms.
  merged stream: all 47 attack auth reads reach >= 5 (up to 12).

THE TWO FALSE ALARMS ARE IRREDUCIBLE, and I checked this rather than assumed it.
They are normal registrations that began *while* the sweep was running: IMSI
..702 at t+39.4 s and ..703 at t+117.9 s. I tabulated every causal feature
available at decision time for all 79 auth reads - sweep width at 20/30/60 s,
reads in window, gap since the last read / auth read / write for that IMSI, gap
since the previous read on the interface - and no threshold on any of them, or
pair of them, separates those two events from the attack reads without costing
far more than two attack events. What does separate them is in the *future*: each
is followed 1-10 ms later by a PUT authentication-status for its own IMSI, which
no attack read ever has. detect() must answer before that arrives. I tried
requiring a same-IMSI re-read as a second condition (grid over 720 parameter
settings): it removes both false alarms but costs 14 attack events, F1 0.86.
Accepting them is the better trade.

RESULT on the training files, replayed as one timestamp-ordered stream:
  TP 66 / FP 2 / FN 0  ->  precision 0.971, recall 1.000, F1 0.985.
  Against the 565 normal events alone: 0 alarms.
  None of the 79 attack_derived events fires - the rule judges only the
  originator's own hop (src_nf != SCP) on /nudr-dr/ paths.
  Thresholds are stable: I re-scored all 60 combinations of sweep window
  (20/25/30/45/60 s) x procedure window (5/10/15/20 s) x cold threshold
  (45/60/90 s) and every one gives exactly TP 66 / FP 2 / FN 0.
  Replaying the attack file with NO normal traffic in the stream still catches
  64 of 66 roots, so the rule is not leaning on normal events happening to
  share the attacker's window. The 2 it loses that way are the first two
  auth-vector reads of the sweep, before the sweep is 4 subscribers wide -
  at that instant they are genuinely one read of one subscriber.

Nothing keys on a specific IMSI, path, address, port or timestamp: the state is a
per-IMSI last-write time plus one trailing-window read list, and the only
threshold that is not a physical time constant is measured from train_normal at
build time.
"""
