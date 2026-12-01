# N35(Nudr) 가입자 데이터 대량 조회 공격을 절차 문맥으로 탐지하는 규칙
"""N35 intrusion-detection rule.

The attack on this interface is bulk subscriber-data harvesting: the adversary
replays legitimate `GET /nudr-dr/...` reads through the SCP while claiming to be
the UDM. Identity fields cannot separate it (see EVIDENCE), so the rule looks at
*procedure context* instead. Four independent signals, OR-ed:

  1. Sweep breadth - the interface is serving many subscribers at once AND most
     of those subscribers have no write backing them. Legitimate UDM reads are
     driven by one UE procedure at a time, and a procedure always writes.
  2. Unbacked provisioned-data read - a provisioned-data read whose subscriber
     has had no write for far longer than any legitimate procedure lasts.
  3. Write-free repeat - the same subscriber's same provisioned-data resource
     read twice with no write in between. A procedure fetches each resource
     once; a sweep re-reads.
  4. Proxy bypass - a request addressed straight at an NF that normal traffic
     only ever reaches through the SCP.

Signal 1 catches the sweep once it is wide; 2 and 3 catch its opening reads
before the breadth has built up. A read that closely follows a write for the
*same* subscriber is exempt from signal 1 - it belongs to an ongoing procedure.
"""

import re
from collections import deque

IFACE = "N35"

# Windows for the two breadth counters of signal 1.
FANOUT_WINDOW_MS = 30_000
BARE_WINDOW_MS = 20_000
# A read within this long after a write for the same subscriber is part of that
# subscriber's active procedure. Normal in-procedure reads trail their write by
# 0.001-0.484 s; 1 s leaves margin without covering the 1.5-60.9 s gaps seen on
# attack reads.
PROCEDURE_MS = 1_000
# Floors for the signal-1 thresholds, in case build() sees degenerate normal data.
MIN_FANOUT = 3
MIN_BARE = 2
# Floor and safety factor for the stale-read threshold calibrated in build().
MIN_STALE_MS = 60_000
STALE_MARGIN = 2
# Two reads of one resource closer together than this, with no intervening
# write, are a re-read rather than two procedures.
REPEAT_MS = 15_000

_SUBJECT = re.compile(r"/(imsi-\d+|nai-[^/]+|msisdn-\d+|extid-[^/]+)(?:/|$)")


def _subject(event):
    """Subscriber identity addressed by a Nudr request, or None."""
    path = event.get("path")
    if not path or "/nudr-dr/" not in path:
        return None
    m = _SUBJECT.search(path.split("?")[0])
    return m.group(1) if m else None


def _resource(path, subject):
    """Path with the subscriber identity blanked out, query string dropped."""
    return path.split("?")[0].replace(subject, "$")


def _is_originating(event):
    """True for the caller's own leg.

    Requests normally appear twice: caller->SCP, then the proxy's SCP->UDR
    relay. Only the first is the request the adversary actually sent, so the
    second is ignored to avoid double-counting breadth and double-reporting.
    """
    return event.get("src_nf") != "SCP"


class _Breadth:
    """The two sliding counters signal 1 compares against its thresholds."""

    def __init__(self):
        self.reads = deque()   # (ts, subject) of recent originating reads
        self.writes = deque()  # (ts, subject) of recent originating writes

    def add_read(self, ts, subject):
        self.reads.append((ts, subject))
        self._trim(ts)

    def add_write(self, ts, subject):
        self.writes.append((ts, subject))
        self._trim(ts)

    def _trim(self, ts):
        horizon = max(FANOUT_WINDOW_MS, BARE_WINDOW_MS)
        while self.reads and ts - self.reads[0][0] > horizon:
            self.reads.popleft()
        while self.writes and ts - self.writes[0][0] > horizon:
            self.writes.popleft()

    def fanout(self, ts):
        """Distinct subscribers read on this interface in the last 30 s."""
        return len({s for t, s in self.reads if ts - t <= FANOUT_WINDOW_MS})

    def bare(self, ts):
        """Of the subscribers read in the last 20 s, how many nothing wrote for."""
        read = {s for t, s in self.reads if ts - t <= BARE_WINDOW_MS}
        written = {s for t, s in self.writes if ts - t <= BARE_WINDOW_MS}
        return len(read - written)


def _calibrate(train_normal):
    """Measure, on normal traffic alone, how wide and how stale reads ever get."""
    breadth = _Breadth()
    last_write = {}
    worst_fanout = worst_bare = worst_stale = 0
    for event in sorted(train_normal, key=lambda e: e.get("ts") or 0):
        subject = _subject(event)
        ts = event.get("ts")
        if subject is None or ts is None or not _is_originating(event):
            continue
        if event.get("method") != "GET":
            last_write[subject] = ts
            breadth.add_write(ts, subject)
            continue
        breadth.add_read(ts, subject)
        worst_fanout = max(worst_fanout, breadth.fanout(ts))
        worst_bare = max(worst_bare, breadth.bare(ts))
        if "/provisioned-data/" in event["path"] and subject in last_write:
            worst_stale = max(worst_stale, ts - last_write[subject])
    return {
        "fanout": max(MIN_FANOUT, worst_fanout) + 1,
        "bare": max(MIN_BARE, worst_bare) + 1,
        "stale": max(MIN_STALE_MS, worst_stale * STALE_MARGIN),
    }


def _proxied_only(train_normal):
    """Destinations that normal traffic only ever reaches via the SCP."""
    senders = {}
    for event in train_normal:
        dst = event.get("dst_nf")
        if dst:
            senders.setdefault(dst, set()).add(event.get("src_nf"))
    return {dst for dst, srcs in senders.items() if srcs == {"SCP"}}


def build(train_normal):
    """Calibrate every threshold against normal traffic, once."""
    train_normal = train_normal or []
    ctx = _calibrate(train_normal)
    ctx["proxied_only"] = _proxied_only(train_normal)
    ctx["breadth"] = _Breadth()
    ctx["last_write"] = {}   # subject -> ts of its most recent write
    ctx["last_read"] = {}    # (subject, resource) -> ts of its most recent read
    return ctx


def detect(event, ctx):
    """True if this request is part of a subscriber-data harvest."""
    # (4) Something addressed a destination that only the proxy ever addresses.
    if _is_originating(event) and event.get("dst_nf") in ctx["proxied_only"]:
        return True

    subject = _subject(event)
    ts = event.get("ts")
    if subject is None or ts is None or not _is_originating(event):
        return False

    if event.get("method") != "GET":
        ctx["last_write"][subject] = ts
        ctx["breadth"].add_write(ts, subject)
        return False

    path = event["path"]
    last_write = ctx["last_write"].get(subject)
    ctx["breadth"].add_read(ts, subject)

    # (1) The interface is serving many subscribers at once and most of them
    #     have nothing writing for them - unless this read trails a write for
    #     its own subscriber and is therefore in-procedure.
    in_procedure = last_write is not None and 0 <= ts - last_write <= PROCEDURE_MS
    if (
        not in_procedure
        and ctx["breadth"].fanout(ts) >= ctx["fanout"]
        and ctx["breadth"].bare(ts) >= ctx["bare"]
    ):
        return True

    if "/provisioned-data/" not in path:
        return False

    key = (subject, _resource(path, subject))
    last_read = ctx["last_read"].get(key)
    ctx["last_read"][key] = ts

    # (2) Provisioned data read with no procedure anywhere near it.
    if last_write is None or ts - last_write > ctx["stale"]:
        return True

    # (3) Same resource read again with no write in between.
    if (
        last_read is not None
        and ts - last_read <= REPEAT_MS
        and not (last_write is not None and last_read < last_write <= ts)
    ):
        return True

    return False


EVIDENCE = """
Interface N35 (Nudr, UDM->SCP->UDR). Training data: 145 attack events
(66 attack_root, 79 attack_derived) and 565 normal events (284 originating legs
plus 281 SCP->UDR relay legs). Every count below was computed by replaying the
two files in timestamp order through this rule's own definitions.

Identity fields separate nothing, exactly as the deployment notes warn. All 284
originating normal events carry src_nf="UDM", dst_nf="SCP", user_agent="UDM";
64 of the 66 attack_root events carry the byte-identical triple. Path and method
do not separate either. Every root is a GET (66/66), and every root path is a
resource normal traffic also reads: authentication-subscription x47, sm-data x8,
am-data x5, smf-selection-subscription-data x5, policy-data/ues am-data x1 -
against 32, 38, 25 and 25 originating normal reads of the first four. The attack
touches 12 subscriber ids, 10 of which also appear in normal traffic, so even a
perfect subscriber allow-list would catch only 9 of the 66 roots.

What separates them is procedure context. Normal N35 traffic runs exactly one UE
procedure at a time: a registration burst is GET authentication-subscription ->
PUT authentication-status -> PUT amf-3gpp-access -> GET am-data -> GET
smf-selection-subscription-data -> GET sm-data -> PUT smf-registrations/1, all
inside ~0.23 s, then DELETE smf-registrations/1 ~7 s later and PATCH
amf-3gpp-access + DELETE authentication-status ~21 s later. The next subscriber's
burst starts ~78.7 s after the last. Normal traffic writes as much as it reads:
120 GET against 97 PUT, 47 DELETE and 20 PATCH. The attack writes nothing - all
66 roots are GETs - and it sweeps subscribers in rotation, reaching 7 distinct
subscribers inside 2.004 s and 12 over the run.

Signal 1 - sweep breadth. Two sliding counters over the originating leg only,
both calibrated by build() from train_normal with a +1 margin:
  * fanout: distinct subscribers read in the last 30 s. Normal traffic never
    exceeds 3, so the threshold is 4. (That 3 comes from the repeated
    authentication-subscription probes for imsi-...701/704/708 in the first 7 s
    of the normal capture.)
  * bare: of the subscribers read in the last 20 s, how many had no write in
    those same 20 s. Normal traffic never exceeds 2, so the threshold is 3.
Requiring both catches all 66 roots. Either counter alone also catches all 66 in
the mixed stream, so the AND costs nothing here while being strictly harder for
unseen normal traffic to trip. Replayed against the attack, the counters run far
above normal: fanout reaches 12 and bare reaches 11.

Signal 1's in-procedure exemption. A read that belongs to a live procedure
follows a write for its own subscriber almost immediately: of the 105 normal
originating reads that have any preceding same-subscriber write, 84 sit within
0.000-0.484 s of it, and the next gap in the distribution is 1.211 s. No attack
root is that close - the smallest root gap is 1.518 s, the largest 60.869 s, and
54 of the 66 roots have no preceding write for their subscriber at all. So the
1 s exemption window falls in an empty band. It removes 6 false positives and
costs zero detections (66 TP / 8 FP without it, 66 TP / 2 FP with it).

Signal 2 - unbacked provisioned-data read. All 88 originating provisioned-data
reads in train_normal have a preceding write for their subscriber, the largest
gap being 39.723 s (an sm-data re-fetch after a smf-registrations DELETE);
build() therefore sets the threshold to 2 x 39.723 = 79.4 s. 16 of the attack's
18 provisioned-data roots target a subscriber with no write at all. Stated as a
window rather than a gap the separation is total: no normal provisioned-data
read has zero writes for its subscriber in the preceding 45 s (minimum 1,
median 2), while 16 of 18 attack provisioned-data roots have zero.

Signal 3 - write-free repeat. Not one of the 88 normal provisioned-data reads is
a write-free re-read of the same resource, at any spacing - a procedure fetches
each resource once, and the one normal re-read pair in the data has a
smf-registrations DELETE between its two halves. 9 attack roots are write-free
re-reads, 1.078-3.400 s apart.

Signal 4 - proxy bypass. In normal traffic UDR is addressed only by the SCP
(117 GET, 97 PUT, 47 DELETE, 20 PATCH, and nothing from any other NF), which is
what "all service-based traffic is proxied" looks like on the wire. build()
learns the set of proxy-only destinations from train_normal and gets {UDR}. One
attack_root - GET authentication-subscription at t+123.526 s - goes UDM->UDR
directly, bypassing the proxy. This signal fires on 0 of 565 normal events.

Result, replaying all 710 events in timestamp order through build()/detect():
66/66 attack_root detected, 2/565 normal events fired, 0 of 79 attack_derived
fired (the SCP->UDR relay leg is deliberately ignored, so one adversary request
is never reported twice). Precision 0.971, recall 1.000, F1 0.985.

The 2 false positives are the leading GET authentication-subscription of the two
normal registrations that start while the sweep is running (imsi-...702 at
t+39.361 s, imsi-...703 at t+117.931 s). Every later event of those two bursts
is correctly spared by the in-procedure exemption; only the opening read, which
arrives before its own procedure has written anything, is caught. I tried to
separate them rather than assuming I could not: over a grid of monotone
threshold conditions on 47 sliding-window features (breadth, read and write
counts, per-subscriber read and write counts, staleness, re-read gaps) - 858
atoms in the suspicious direction, 91581 false-positive-free conjunctions of two
of them - the best cover whose thresholds can be calibrated from normal traffic
with a margin catches 60 of 66 roots at 0 FP, which scores F1 0.952, worse than
accepting the two. Covers that reach 66/0 do exist, but every one of them leans
on a threshold that cannot be derived from normal traffic: the cheapest is
"subscriber idle >= 33.427 s AND >= 2 unbacked subscribers read in 10 s", where
33.427 s is itself an attack event's value sitting 6% above the larger of these
two false positives, and where the second half has zero margin over normal
traffic (normal reaches exactly 2). In steady state a normal registration's
leading read is idle ~78.7 s, so that condition would fire on every normal
registration that overlaps a sweep - it fits these two events, it does not
describe the attack. The honest discriminator for these two reads is the PUT
authentication-status that follows 3-12 ms later, and that is in the future when
detect() must answer.

Replayed on the 565 normal events alone, with no attack traffic in the stream,
the rule fires on 0 of 565. Measured on normal traffic alone the counters peak at
fanout 3 and bare 2; measured on those same normal events sitting inside the
sweep they reach fanout 10 and bare 7. So the false-positive rate here is set by
how many normal procedures overlap the attack, not by anything about normal
traffic itself: one leading read per overlapping registration, 2 of the 9
registrations in this capture.

Signals 2, 3 and 4 exist for robustness, not for the training score. Replaying
the attack events alone, so that no normal traffic pre-loads the breadth
counters, signal 1 by itself catches only 54 of 66 roots - it misses the sweep's
first 17 seconds. All four together reach 64 of 66 on that harder replay, while
leaving the mixed-stream result unchanged at 66 TP / 2 FP. Signals 2+3+4 without
any breadth counter catch 18 roots at 0 FP.

Known exposure of signal 2: it treats "no write ever seen for this subscriber"
as unbacked, so a normal provisioned-data read would fire it if the capture
began between a registration's writes and its reads. In train_normal that gap is
0.006-0.484 s out of a ~78.7 s cycle, so the exposure is one boundary in roughly
two hundred. Guarding it with a warm-up window costs a real detection (the
sweep's first read, at t+10.419 s) and saves nothing measurable here, so it is
left unguarded.

Parameters sit on plateaus, not knife edges. Sweeping each one alone and holding
the rest, the mixed result stays exactly 66 TP / 2 FP across: fanout window
20-90 s (chosen 30 s), bare window 15-60 s (chosen 20 s), procedure window
0.3-1.5 s (chosen 1 s), stale floor 30-180 s (chosen 60 s), stale margin 1-6x
(chosen 2x), repeat window 2-60 s (chosen 15 s). Every threshold that decides
anything is computed by build() from train_normal rather than written in. No
subscriber id, port, address, timestamp or other capture-specific value is
referenced anywhere in the rule.
"""
