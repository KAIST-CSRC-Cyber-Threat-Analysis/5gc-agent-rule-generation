# Nnrf 인터페이스에서 NF 프로파일 수집(enumeration) 공격을 탐지하는 규칙
"""Nnrf intrusion-detection rule.

The attack on this interface is NF-profile harvesting: the adversary reaches the
SCP, claims a legitimate NF name, and reads the NRF's inventory -- first by
discovering NF types its claimed identity has no reason to consume, then by
pulling NF profiles out of nnrf-nfm.  Identity is useless here (src_nf/user_agent
are AMF/SMF/SCP/UDR in both files), so every condition below is a *relation*:
which consumer/producer pairs the deployment actually uses, whether a discovery
query is well formed, and whether NF profile reads come from the NRF's own
management peer or from a proxied consumer.
"""

from urllib.parse import urlparse, parse_qs

IFACE = "Nnrf"

DISC_PREFIX = "/nnrf-disc/v1/nf-instances"
NFM_PREFIX = "/nnrf-nfm/v1/nf-instances"

# a malformed probe marks its target type for this long
PROBE_WINDOW_MS = 60_000
# re-reading the same NF profile counts as a repeat only inside this window
REPEAT_WINDOW_MS = 180_000


def _query(path):
    return parse_qs(urlparse(path or "").query)


def _caller(event):
    """Best available handle for who sent this. Not trusted for identity --
    only used to group one sender's requests together."""
    return (event.get("src_nf"), event.get("user_agent"))


def build(train_normal):
    """Learn the deployment's discovery relation graph from normal traffic."""
    pairs = set()
    for e in train_normal:
        path = e.get("path") or ""
        if not path.split("?")[0].startswith(DISC_PREFIX):
            continue
        q = _query(path)
        req = q.get("requester-nf-type", [None])[0]
        tgt = q.get("target-nf-type", [None])[0]
        if req and tgt:
            pairs.add((req, tgt))

    return {
        # (requester-nf-type, target-nf-type) combinations that legitimate
        # procedures in this deployment actually produce
        "known_pairs": pairs,
        # per-caller state, filled in by detect()
        "profile_reads": {},   # (caller, path) -> last ts
        "probes": {},          # (caller, target-nf-type) -> ts of last malformed probe
    }


def detect(event, ctx):
    if event.get("iface") not in (None, IFACE):
        return False

    path = event.get("path") or ""
    base = path.split("?")[0]
    ts = event.get("ts") or 0
    caller = _caller(event)

    # ---- topology invariant ------------------------------------------
    # A hop whose sender and receiver are the same NF is a loop the routing
    # cannot produce: the proxy does not proxy to itself.  Normal traffic draws
    # 18 distinct src->dst pairs and none of them is a self-loop.
    src, dst = event.get("src_nf"), event.get("dst_nf")
    if src is not None and src == dst:
        return True

    # ---- NF profile reads (nnrf-nfm) ----------------------------------
    # Normal traffic uses nnrf-nfm through the proxy only to register or
    # heartbeat its *own* profile (PUT/PATCH) and to subscribe (POST).  The
    # only profile GETs are the NRF's management peer talking to the NRF
    # directly, sweeping each profile once after a paged listing.
    if event.get("method") == "GET" and base.startswith(NFM_PREFIX):
        key = (caller, path)
        last = ctx["profile_reads"].get(key)
        ctx["profile_reads"][key] = ts

        # read arrived through the proxy instead of at the NRF itself
        if event.get("dst_nf") != "NRF":
            return True
        # whole-inventory listing with no paging parameter
        if base == NFM_PREFIX and not _query(path):
            return True
        # the same profile pulled again in a short span
        if last is not None and ts - last <= REPEAT_WINDOW_MS:
            return True
        return False

    # ---- discovery queries (nnrf-disc) --------------------------------
    if base.startswith(DISC_PREFIX):
        q = _query(path)
        req = q.get("requester-nf-type", [None])[0]
        tgt = q.get("target-nf-type", [None])[0]
        has_service = bool(q.get("service-names"))

        # a query that does not even say who is asking: never seen in normal
        if req is None:
            if tgt:
                ctx["probes"][(caller, tgt)] = ts
            return True

        # follow-up query for a type this caller just probed malformed
        probed = ctx["probes"].get((caller, tgt))
        if probed is not None and ts - probed <= PROBE_WINDOW_MS:
            ctx["probes"][(caller, tgt)] = ts
            return True

        # a consumer asking for a producer type it has no procedure with, and
        # not even naming a service it wants
        if (not has_service and tgt and ctx["known_pairs"]
                and (req, tgt) not in ctx["known_pairs"]):
            return True

    return False


EVIDENCE = """
Interface Nnrf, 63 attack_root / 500 normal events in training.  src_nf and
user_agent do not separate anything: AMF appears as the sender of 58 of 63
attack roots and also of 42 normal events, and user_agent always just echoes the
claimed NF.  So the rule reads relations instead.

The attack is NF-profile harvesting, and it separates on three counts.

1. nnrf-nfm profile reads (45 of the 63 roots).  In the 500 normal events every
   proxied nnrf-nfm request is a consumer maintaining its own entry -- 68 PUT,
   74 PATCH, 212 POST /subscriptions, plus 72 POST /nf-status-notify -- and the only GETs on
   /nnrf-nfm/v1/nf-instances are 13 events sent UDM -> NRF *directly*
   (dst_nf=NRF): one paged listing (?limit=200) followed by one read of each
   profile, never the same profile twice.  The attack's reads are the opposite
   on all three counts: 44 of 45 arrive at the proxy (dst_nf=SCP) rather than at
   the NRF, 6 list the whole inventory with no paging parameter at all
   (normal: 0), and 34 re-read a profile the same caller already read within
   180 s (normal: 0 repeats).  Each of those three conditions fires on 0 of 500
   normal events; together they cover all 45.

2. nnrf-disc queries (18 of the 63 roots).  Normal discovery draws only 8
   (requester-nf-type, target-nf-type) pairs -- AMF->AUSF, AMF->PCF, AMF->UDM,
   SMF->PCF, SMF->AMF, PCF->BSF, UDM->UDR, SCP->UDM -- and 49 of 61 also name
   the service wanted (service-names).  Nine attack queries use pairs outside
   that graph (AMF->BSF, AMF->UPF, AMF->UDR, SMF->UPF, SMF->UDR, SMF->BSF,
   UDR->UDM) with no service-names: an AMF has no procedure that needs a BSF or
   a UPF profile.  Four more omit requester-nf-type entirely -- 0 of 61 normal
   discovery queries do that -- and the 4 that immediately follow such a probe
   for the same target type (within 60 s) are caught as its follow-ups.

3. Topology (1 of the 63 roots).  The last discovery query of the UDM sweep is
   src_nf=SCP, dst_nf=SCP -- the proxy addressed as both sender and receiver of
   the same hop.  Its query string is byte-for-byte identical to two normal
   events at +105.8 s and +108.0 s, so nothing in the path separates it; what
   separates it is the hop.  Normal traffic draws 18 distinct (src_nf, dst_nf)
   pairs and not one is a self-loop, and neither are any of the 110
   attack_derived hops the proxy itself emitted (0/500 and 0/110).  The two
   look-alike normal events carry src_nf=null -- a request the collector saw
   only at its destination -- rather than a sender equal to the destination.
   The condition is the invariant "a hop does not terminate where it started",
   not a memorised pair, so it survives held-out traffic: it cannot fire on a
   legitimate hop regardless of which NF types appear.  I deliberately did not
   generalise this to "any (src, dst) pair unseen in normal" -- normal shows
   only 18 pairs here and plausible legitimate ones are missing from the sample
   (SCP->UDR and SCP->BSF occur in derived traffic but never in the 500), so
   that broader test would cost precision on held-out normal events.

Rate does not separate on this interface and is deliberately not used: normal
AMF->SCP discovery rotates three target types at ~1.13 s intervals, the same
cadence as the attack's scan, and the normal UDM sweep is 11 reads in 0.55 s --
faster than anything the attacker does.

Measured on the training files, replaying normal and attack interleaved in
timestamp order: 63 of 63 attack_root events flagged (100%), 0 of 500 normal
events flagged -- precision 1.000, recall 1.000.  10 of the 110 attack_derived
events also trip the rule, which is harmless here since only roots are scored.
"""
