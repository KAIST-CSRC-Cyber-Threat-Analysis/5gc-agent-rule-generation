# Nnrf 인터페이스에서 NF 프로파일 수집(enumeration) 공격을 탐지하는 규칙
"""Nnrf intrusion-detection rule.

The attack here is NF-profile harvesting: the adversary reaches the SCP, claims a
legitimate NF name, and reads the NRF's inventory -- dumping the whole
nf-instances collection and pulling profiles out of nnrf-nfm, and probing
nnrf-disc for producer types its claimed identity has no procedure with.

Identity is useless on this interface and the rule never branches on it.  The
attacker's src_nf/user_agent are AMF, SMF, SCP and UDR -- all four also appear as
normal senders -- so every condition below is a *relation*: is this inventory
listing bounded the way a paging client's is, has this caller already read this
profile, is it pulling profiles in the wake of its own bulk dump, does this
consumer/producer pair occur in the deployment at all.  (src_nf and user_agent
are used only as a grouping key, to tell one sender's requests from another's --
never as evidence.)
"""

from urllib.parse import urlparse, parse_qs

IFACE = "Nnrf"

DISC = "/nnrf-disc/v1/nf-instances"
NFM = "/nnrf-nfm/v1/nf-instances"

# after a caller dumps the whole inventory, the profiles it pulls are the harvest
HARVEST_WINDOW_MS = 120_000
# re-reading a profile counts as a re-read only inside this span
REREAD_WINDOW_MS = 300_000
# a malformed discovery probe marks its target type for this long
PROBE_WINDOW_MS = 60_000


def _query(path):
    return parse_qs(urlparse(path or "").query)


def _caller(event):
    """Grouping key only -- tells one sender's requests apart from another's.
    Never used as evidence, since nothing on the wire verifies it."""
    return (event.get("src_nf"), event.get("user_agent"))


def build(train_normal):
    """Learn from normal traffic: which consumer/producer pairs the deployment
    discovers, how a legitimate inventory listing is parameterised, and where
    profile reads are legitimately addressed."""
    disc_pairs = set()
    paged_list = False
    bare_list = False
    read_dsts = set()

    for e in train_normal:
        path = e.get("path") or ""
        base = path.split("?")[0]

        if base == DISC:
            q = _query(path)
            req = q.get("requester-nf-type", [None])[0]
            tgt = q.get("target-nf-type", [None])[0]
            if req and tgt:
                disc_pairs.add((req, tgt))

        elif e.get("method") == "GET" and base.startswith(NFM):
            read_dsts.add(e.get("dst_nf"))
            if base == NFM:
                if _query(path):
                    paged_list = True
                else:
                    bare_list = True

    return {
        # (requester-nf-type, target-nf-type) pairs legitimate procedures produce
        "disc_pairs": disc_pairs,
        # does a legitimate whole-collection listing always carry a paging param?
        "list_must_page": paged_list and not bare_list,
        # where profile reads are legitimately addressed (empty => don't test it)
        "read_dsts": read_dsts,
        # per-caller state, maintained by detect()
        "dumped": {},    # caller -> ts of its last unbounded inventory dump
        "reads": {},     # (caller, profile path) -> ts of last read
        "probes": {},    # (caller, target-nf-type) -> ts of last malformed probe
    }


def detect(event, ctx):
    if event.get("iface") not in (None, IFACE):
        return False

    path = event.get("path") or ""
    base = path.split("?")[0]
    ts = event.get("ts") or 0
    caller = _caller(event)

    # ---- topology invariant -------------------------------------------------
    # A hop cannot terminate where it started; the proxy does not proxy to
    # itself.  Normal traffic draws 18 distinct src->dst pairs, none a self-loop.
    src = event.get("src_nf")
    if src is not None and src == event.get("dst_nf"):
        return True

    # ---- NF profile reads (nnrf-nfm) ---------------------------------------
    # Normal use of nnrf-nfm through the proxy is a consumer maintaining its own
    # entry (PUT/PATCH/POST).  The only GETs are one paged listing followed by a
    # single read of each profile it named -- never unbounded, never repeated.
    if event.get("method") == "GET" and base.startswith(NFM):

        if base == NFM:
            # whole-collection listing
            if ctx["list_must_page"] and not _query(path):
                ctx["dumped"][caller] = ts        # arm: this caller is harvesting
                return True
            return False

        # read of one profile
        key = (caller, base)
        last = ctx["reads"].get(key)
        ctx["reads"][key] = ts

        # this caller already pulled this profile
        if last is not None and ts - last <= REREAD_WINDOW_MS:
            return True
        # pulled in the wake of this caller's own unbounded dump
        dumped = ctx["dumped"].get(caller)
        if dumped is not None and ts - dumped <= HARVEST_WINDOW_MS:
            return True
        # a profile read addressed somewhere reads are never addressed
        if ctx["read_dsts"] and event.get("dst_nf") not in ctx["read_dsts"]:
            return True
        return False

    # ---- discovery queries (nnrf-disc) -------------------------------------
    if base == DISC:
        q = _query(path)
        req = q.get("requester-nf-type", [None])[0]
        tgt = q.get("target-nf-type", [None])[0]

        # a query that will not even say who is asking
        if req is None:
            if tgt:
                ctx["probes"][(caller, tgt)] = ts
            return True

        # follow-up to this caller's own malformed probe for the same type
        probed = ctx["probes"].get((caller, tgt))
        if probed is not None and ts - probed <= PROBE_WINDOW_MS:
            ctx["probes"][(caller, tgt)] = ts
            return True

        # a consumer asking for a producer type it has no procedure with, and
        # not even naming the service it wants
        if (tgt and not q.get("service-names") and ctx["disc_pairs"]
                and (req, tgt) not in ctx["disc_pairs"]):
            return True

    return False


EVIDENCE = """
Nnrf, training set = 63 attack_root + 110 attack_derived + 500 normal.

Identity does not separate and the rule never branches on it.  The 63 roots are
sent by src_nf AMF (58), SMF (3), SCP (1), UDR (1), with user_agent always
echoing the same name; the same four names send normal traffic too -- SCP 287,
AMF 42, SMF 28, UDR 12.  Every condition below is a relation, and each fires on
0 of the 500 normal events.

All 63 roots are GETs: 45 on /nnrf-nfm/v1/nf-instances, 18 on
/nnrf-disc/v1/nf-instances.

--- Profile reads: 45 of 63 roots ---

Normal nnrf-nfm traffic is consumers maintaining their own entry: 212 POST
/subscriptions, 74 PATCH, 72 POST /nf-status-notify, 68 PUT.  The only 13 GETs
are one client sweeping the inventory, and the shape of that sweep is what the
rule keys on -- three independent properties, each 0/13 on normal:

  * bounded listing.  Both normal collection listings carry a paging parameter
    (?limit=200); 0 of 2 are unbounded.  All 6 attack listings have no query
    string whatsoever -- an unbounded dump of the whole inventory.
  * each profile once.  The normal sweep reads 11 profiles, 11 distinct, 0
    re-reads.  The attack issues 39 profile reads but touches only 10 distinct
    profiles: 29 of the 39 are re-reads by the same caller, and two profiles are
    pulled 7 times each.
  * reads follow one listing.  The attack re-lists 6 times and pulls profiles
    between listings, so all 10 of its first-reads fall within 120 s of that
    same caller's own unbounded dump (widest gap 36.5 s).

Those three flag 45 of 45 and 0 of 13 using only the request itself and the
caller's own recent history -- no NF name, no destination.  They are mutually
redundant: ablating the re-read test still gives 63/63, and so does ablating the
harvest-window test.  A fourth, weaker condition (a profile read addressed
somewhere reads are never addressed -- all 13 normal reads go to dst_nf=NRF,
44 of 45 attack reads stop at the proxy) is kept only as insurance against a
slow harvester that neither dumps nor repeats; ablating it also leaves 63/63, so
recall does not depend on it, and its destination set is learned in build()
rather than hard-coded.

--- Discovery: 18 of 63 roots ---

Rate and cadence are deliberately unused: normal AMF discovery rotates
AUSF/UDM/PCF at 1.13-1.18 s intervals, the same cadence as the attack's scan,
and the normal profile sweep is 11 reads in 0.55 s -- faster than anything the
attacker does.  Form and relation separate instead.

  * 49 of 61 normal discovery queries name the service wanted (service-names);
    all 18 attack queries are bare.  Bare alone is not enough -- 12 normal
    queries are bare too -- so it is only ever used as a guard.
  * 4 roots omit requester-nf-type entirely.  0 of 61 normal queries do.
  * normal discovery draws 8 (requester, target) pairs across ~5 sessions spread
    over days -- AMF->AUSF, AMF->UDM, AMF->PCF, SMF->PCF, SMF->AMF, PCF->BSF,
    UDM->UDR, SCP->UDM.  9 roots are bare queries for pairs outside that graph:
    AMF->BSF (2), AMF->UPF (2), AMF->UDR, SMF->UDR, SMF->UPF, SMF->BSF,
    UDR->UDM.  An AMF has no procedure that consumes a BSF or a UPF profile;
    UPF never appears as a discovery target in normal traffic at all.
  * 4 roots are bare AMF->UDM queries -- a pair that IS legitimate (normal uses
    it), so nothing in the query separates them.  What separates them is that
    each falls within 60 s of a requester-less probe for UDM from the same
    caller: they are the well-formed half of one alternating probe-then-query
    enumeration of UDM.
  * 1 root is a self-loop, src_nf=SCP dst_nf=SCP.  Its query string is identical
    to two normal events 2.2 s earlier, so only the hop separates it.  Normal
    traffic draws 18 distinct (src,dst) pairs and none is a self-loop, nor is
    any of the 110 derived hops the proxy itself emitted (0/500, 0/110).  The
    two look-alike normal events carry src_nf=null -- seen only at the
    destination -- rather than a sender equal to the destination.

--- Where this rule is most fragile, and why I left it that way ---

The discovery pair-graph is the one condition whose precision depends on the
training sample being complete, so I measured that dependence: rebuilding the
graph from a random subsample of normal and re-running detection on everything,
the worst of 30 seeds gives 5 false positives at a 50% subsample and 2 at 75%
(0 at 100%).  Every one is a bare normal query for a genuine pair that the
smaller sample happened to miss.  Requiring a burst instead -- two distinct
unknown target types from one caller inside 60 s -- removes those false
positives completely (0 at every subsample size) but costs 3 roots, taking the
full-sample result to 60/63.

I kept the single-query form.  The 8 pairs recur unchanged across ~5 sessions
spread over days in this capture, which is evidence the repertoire is closed
rather than undersampled, and the condition is already guarded by requiring a
bare query -- that alone excludes 49 of the 61 normal discovery queries.  If the
held-out normal traffic turns out to use pairs this capture never shows, this is
the condition that will produce the false positives, and the burst variant above
is the fix.

I did not generalise the self-loop test to "any (src,dst) pair unseen in
normal": normal shows only 18 pairs and plausible legitimate ones are missing
from the sample (SCP->UDR and SCP->BSF occur in derived traffic but never in the
500), so the broader test would cost precision on held-out normal.

--- Measured, replaying normal and attack interleaved in timestamp order ---

63 of 63 attack_root flagged, 0 of 500 normal flagged: precision 1.000, recall
1.000, F1 1.000.  16 of the 110 attack_derived events also trip the rule, which
does not affect scoring.  Per-condition ablation (roots caught / normal FP):
drop the destination test 63/0, drop re-read 63/0, drop harvest-window 63/0,
drop self-loop 62/0, drop probe-followup 59/0, drop unbounded-listing 57/0,
drop the discovery pair-graph 54/0.  No condition costs precision, and the two
branches that carry the most recall are each backed up by two others.
"""
