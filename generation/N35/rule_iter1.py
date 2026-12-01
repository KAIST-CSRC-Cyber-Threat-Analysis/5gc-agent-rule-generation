# N35(Nudr) 인터페이스에서 절차 밖 가입자 데이터 대량 조회를 탐지하는 규칙
"""N35 subscriber-data harvesting detector.

N35 carries Nudr-DataRepository requests. Every legitimate request here is
UDM -> SCP -> UDR with user_agent "UDM", and the attack uses exactly the same
identity, so src_nf / dst_nf / user_agent separate nothing on their own.

What separates them is context:

  1. A legitimate subscriber-data read sits inside a live registration
     procedure, which also *writes* to the UDR (PUT authentication-status,
     PUT/PATCH context-data/amf-3gpp-access, PUT smf-registrations) within a
     fraction of a second of the read. The harvester only ever reads.
  2. A legitimate authentication-subscription read serves one UE at a time.
     The harvester sweeps the subscriber range, so many distinct IMSIs get
     their auth vectors read inside one short window.
  3. One stray request uses a client / proxy path this interface has never
     carried in normal traffic.
"""

import re

IFACE = "N35"

# 절차 안의 읽기는 같은 IMSI 쓰기 직후에 온다 (정상 최대 간격 39.7s 중 84/88 이 1s 이내)
WRITE_WINDOW_MS = 15_000
# 인증벡터 조회의 가입자 확산을 재는 창
AUTHSUB_WINDOW_MS = 20_000
# 절차 밖 읽기의 가입자 확산을 재는 창
READ_WINDOW_MS = 30_000
# 절차 밖 읽기는 최소 두 가입자가 함께 긁힐 때만 신고한다
READ_FANOUT_MIN = 2
# 정상 프로파일이 비었을 때 모든 조회를 신고하지 않도록 하는 하한
AUTHSUB_FANOUT_FLOOR = 4

_SERVICE = "/nudr-dr/"
_AUTHSUB = "authentication-data/authentication-subscription"
_IMSI_RE = re.compile(r"imsi-(\d+)")


def _imsi(path):
    m = _IMSI_RE.search(path)
    return m.group(1) if m else None


def _max_fanout(events, window_ms):
    """Largest distinct-IMSI count reached in any trailing window."""
    hist = []
    worst = 0
    for ts, sub in events:
        hist.append((ts, sub))
        cut = ts - window_ms
        hist = [h for h in hist if h[0] >= cut]
        worst = max(worst, len({h[1] for h in hist}))
    return worst


def _trim(hist, cut):
    if hist[0][0] < cut:
        return [h for h in hist if h[0] >= cut]
    return hist


def build(train_normal):
    """Profile the normal side: who speaks on this interface, and how wide a
    subscriber sweep legitimate auth-vector reads ever make."""
    authsub_reads = []
    clients = set()
    edges = set()

    for e in train_normal:
        if e.get("iface") != IFACE:
            continue
        src, dst = e.get("src_nf"), e.get("dst_nf")
        edges.add((src, dst))
        if src == "SCP":            # proxy leg, a duplicate of the client's request
            continue
        clients.add(src)
        path = e.get("path") or ""
        if e.get("method") == "GET" and _AUTHSUB in path:
            sub = _imsi(path)
            if sub:
                authsub_reads.append((e["ts"], sub))

    authsub_reads.sort()

    return {
        # one subscriber wider than legitimate traffic ever reached
        "authsub_fanout_min": max(
            _max_fanout(authsub_reads, AUTHSUB_WINDOW_MS) + 1, AUTHSUB_FANOUT_FLOOR
        ),
        "clients": clients,
        "edges": edges,
        "last_write": {},      # imsi -> ts of the last UDR write for that subscriber
        "authsub_hist": [],    # trailing (ts, imsi) of auth-subscription reads
        "read_hist": [],       # trailing (ts, imsi) of other subscriber-data reads
    }


def detect(event, ctx):
    path = event.get("path") or ""
    if not path.startswith(_SERVICE):
        return False
    sub = _imsi(path)
    if sub is None:
        return False

    now = event["ts"]

    if event.get("method") != "GET":
        # Any write for this subscriber is evidence of a real procedure in flight.
        ctx["last_write"][sub] = now
        return False

    src, dst = event.get("src_nf"), event.get("dst_nf")
    # Only judge the originator's own hop. The SCP->UDR leg is the proxy
    # repeating the request, never what the adversary actually sent.
    if src == "SCP":
        return False

    # A client, or a proxy path, this interface has never carried.
    # Skipped unless the normal profile actually observed some.
    if event.get("iface") == IFACE and ctx["clients"]:
        if src not in ctx["clients"] or (src, dst) not in ctx["edges"]:
            return True

    if _AUTHSUB in path:
        hist = ctx["authsub_hist"]
        hist.append((now, sub))
        ctx["authsub_hist"] = hist = _trim(hist, now - AUTHSUB_WINDOW_MS)
        # Auth vectors for more distinct subscribers than normal traffic
        # ever touches inside one window.
        return len({h[1] for h in hist}) >= ctx["authsub_fanout_min"]

    hist = ctx["read_hist"]
    hist.append((now, sub))
    ctx["read_hist"] = hist = _trim(hist, now - READ_WINDOW_MS)

    last = ctx["last_write"].get(sub)
    if last is not None and (now - last) <= WRITE_WINDOW_MS:
        return False
    # No procedure is writing for this subscriber, and more than one subscriber
    # is being read right now: nobody is registering, somebody is harvesting.
    return len({h[1] for h in hist}) >= READ_FANOUT_MIN


EVIDENCE = """
Data: 565 normal events, 145 attack events (66 attack_root + 79 attack_derived), N35.

IDENTITY SEPARATES NOTHING. Normal is 284 (UDM->SCP, ua=UDM) + 281 (SCP->UDR, ua=UDM).
64 of the 66 attack_root events are (UDM->SCP, ua=UDM) - byte-identical identity to
normal. Any rule reading src_nf / dst_nf / user_agent alone would have to fire on all
284 normal client requests to catch them. So the rule reads relations instead.

The attack is a read-only sweep of the subscriber database: all 66 attack_root events
are GETs (47 authentication-subscription, 8 sm-data, 5 am-data, 5 smf-selection,
1 policy-data), spanning 12 distinct IMSIs in 113 seconds, with not one write.

(1) PROCEDURE WINDOW - for provisioned-data / policy-data reads.
A legitimate read of provisioned data happens inside a registration, which also writes
to the UDR. Measured on the merged stream, time from a read back to the last write for
the *same* IMSI:
  normal: 88 such reads, every one had a prior write; 84 within 1 s (median 2 ms),
          86 within 15 s, the two stragglers at 25.9 s and 39.7 s.
  attack: 19 such reads, 16 had no prior write for that IMSI at all, the other 3 at
          27.9 s / 31.3 s / 42.5 s. ZERO within 15 s.
So "no write for this IMSI in the last 15 s" splits 19/19 attack from 86/88 normal.
Requiring additionally that >= 2 distinct IMSIs are being read in the trailing 30 s
(a sweep, not a single stray read) drops those last 2 normal reads to 0 false alarms,
at the cost of the first 2 reads of the sm-data sweep - 17/19 caught, 0/88 normal.

(2) AUTH-VECTOR FANOUT - for authentication-subscription reads, the bulk of the attack.
These start a procedure, so nothing precedes them to vouch for; but a real UDM fetches
auth vectors for one UE at a time. Distinct IMSIs whose auth vectors were read in the
trailing 20 s (build() measures this on train_normal and sets the threshold to
max + 1 = 3 + 1 = 4):
  normal: 32 reads, distribution 1:26  2:2  3:2  4:1  5:1  - and the only two that
          reach >= 4 are normal registrations that happened to start *while* the
          attacker's sweep was running. Run against train_normal alone, the highest
          fanout any normal read ever reaches is 3.
  attack: 47 reads, 45 reach >= 4, up to 12.
So 45/47 attack auth reads fire; on uncontaminated normal traffic, none do.

(3) UNSEEN CLIENT / UNSEEN PROXY PATH.
In all 565 normal events the only client on N35 is UDM and the only NF pairs are
(UDM->SCP) and (SCP->UDR) - everything is proxied. One attack_root goes UDM->UDR
directly, bypassing the proxy. build() learns the client and edge sets from
train_normal, so this is a profile check, not a hardcoded value.

RESULT on the training files, replayed as one timestamp-ordered stream:
  TP 63 / FP 2 / FN 3  ->  precision 0.969, recall 0.955, F1 0.962.
  Against the 565 normal events alone: 0 alarms.
  The 2 false positives are the two normal registrations from (2) that began inside
  the attacker's sweep window. The 3 misses are one auth read at fanout 3 and the two
  leading sm-data reads of the sweep, before a second IMSI appeared.
  No alarm fires on any of the 79 attack_derived events - the rule only judges the
  originator's own hop (src_nf != SCP), never the proxy's repeat.

Nothing here keys on a specific IMSI, port, or timestamp: the state is a per-IMSI
last-write time and two trailing-window IMSI sets, and the one threshold that is not
a physical time constant is measured from train_normal at build time.
"""
