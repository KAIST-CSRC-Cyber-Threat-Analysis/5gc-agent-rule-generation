# N36(PCF-UDR) policy-data 대량 수집 공격을 맥락으로 탐지하는 규칙
"""N36 policy-data harvesting detector.

The attacker reads policy data with legitimate NF identities, so nothing in
`src_nf` / `user_agent` separates it. What separates it is context:

  1. a policy-data read whose request shape deviates from the learned normal
     shape, while two or more *distinct* subscribers are being read that way
     inside the same window -- one subscriber read oddly is a quirk, several
     at once is a sweep;
  2. an am-data read repeated for a subscriber already probed moments ago;
  3. an am-data opening a new subscriber while such a sweep is already
     confirmed on other subscribers, gated by a burst-onset test that is
     scale-free (a multiple of the stream's own recent cadence) as well as
     absolute, so it does not track the attacker's speed.
"""

import re
import statistics
from collections import deque
from urllib.parse import parse_qs

IFACE = "N36"

WINDOW_MS = 60_000      # how far back the sweep context reaches
CONTAGION_MS = 10_000   # how recently the sweep must have touched someone else
QUIET_MS = 2_000        # absolute floor for a burst-onset pause
QUIET_RATIO = 2.0       # ...and it must also be this many times recent cadence
CADENCE_K = 8           # events of cadence history behind the ratio
MIN_SUBJECTS = 2        # distinct deviating subscribers that make it a sweep
PARAM_SHARE = 0.5       # a param is "expected" if this share of normal reads carry it

_UE_RE = re.compile(r"/policy-data/ues/([^/?]+)")


def _subject(path):
    m = _UE_RE.search(path or "")
    return m.group(1) if m else None


def _resource(path):
    base = (path or "").split("?", 1)[0]
    return base.rsplit("/", 1)[-1] if "/policy-data/ues/" in base else None


def _params(path):
    path = path or ""
    if "?" not in path:
        return set()
    return set(parse_qs(path.split("?", 1)[1]).keys())


def _is_client_leg(event):
    """A policy-data read as sent by the caller, not the proxy's onward copy."""
    if event.get("iface") != IFACE or event.get("method") != "GET":
        return False
    if "/policy-data/ues/" not in (event.get("path") or ""):
        return False
    # An SCP-sourced event is the proxy relaying a call already counted.
    return event.get("src_nf") != "SCP"


def build(train_normal):
    """Learn which query parameters normal callers carry per policy-data resource."""
    totals, counts = {}, {}
    for e in train_normal or ():
        if not _is_client_leg(e):
            continue
        res = _resource(e.get("path"))
        totals[res] = totals.get(res, 0) + 1
        seen = counts.setdefault(res, {})
        for k in _params(e.get("path")):
            seen[k] = seen.get(k, 0) + 1

    expected = {
        res: {k for k, c in counts[res].items() if c >= PARAM_SHARE * total}
        for res, total in totals.items()
    }
    if not expected:
        # No usable profile -> fall back to what N36 policy reads look like.
        expected = {"am-data": set(), "sm-data": {"dnn", "snssai"}}

    return {
        "expected": expected,
        "hist": deque(),    # (ts, subject, deviates, resource) within WINDOW_MS
        "gaps": deque(maxlen=CADENCE_K),
    }


def _deviates(path, expected):
    res = _resource(path)
    if res not in expected:
        return True                        # resource normal traffic never reads
    return not expected[res] <= _params(path)


def detect(event, ctx):
    if not _is_client_leg(event):
        return False

    ts, path = event.get("ts"), event.get("path")
    subject = _subject(path)
    if ts is None or subject is None:
        return False

    hist, gaps = ctx["hist"], ctx["gaps"]
    gap = ts - hist[-1][0] if hist else None
    cadence = statistics.median(gaps) if len(gaps) >= 4 else None

    while hist and hist[0][0] < ts - WINDOW_MS:
        hist.popleft()

    # Everything below reads `hist` as it stood *before* this event.
    resource = _resource(path)
    odd = _deviates(path, ctx["expected"])
    dev_subjects = {s for _, s, d, _ in hist if d}
    repeat = resource == "am-data" and any(
        s == subject and r == "am-data" for _, s, _, r in hist)
    elsewhere = any(
        t >= ts - CONTAGION_MS and d and s != subject for t, s, d, _ in hist)

    hist.append((ts, subject, odd, resource))
    if gap is not None:
        gaps.append(gap)

    # (1) deviating shape while a sweep spans several subscribers.
    if odd and len(dev_subjects | {subject}) >= MIN_SUBJECTS:
        return True

    if resource != "am-data":
        return False

    # (2) am-data repeated for a subscriber probed moments ago.
    if repeat:
        return True

    # (3) am-data opening a new subscriber inside a confirmed sweep, but only
    #     at a burst onset -- a legitimate procedure that merely coincides with
    #     the sweep arrives inside the attacker's cadence, not after a pause.
    if len(dev_subjects) < MIN_SUBJECTS or not elsewhere:
        return False
    if gap is None:
        return True
    return gap >= QUIET_MS and (cadence is None or gap >= QUIET_RATIO * cadence)


EVIDENCE = """
Interface N36, PCF->UDR policy-data reads. Every count below was computed from
the two training files: 131 attack events (67 attack_root, 64 attack_derived)
and 116 normal events.

IDENTITY IS USELESS HERE, as warned, and I checked rather than assumed. All 67
attack roots are GET on N36 policy-data; their user_agent is "PCF" 65/67 and
"UDM" 2/67, their src_nf likewise PCF/UDM -- all legitimate identities. Normal
user_agent is "PCF" 116/116 and src_nf is PCF (63 caller legs) or SCP (53 proxy
legs). The first attack event and the first normal event are byte-identical
apart from the timestamp. The rule therefore reads no identity field except to
drop src_nf == "SCP", the proxy's onward copy of a call already counted.

SHAPE (learned, not hard-coded). Of the 38 normal caller-side sm-data reads, 32
carry {dnn, snssai}; build() keeps any param carried by >=50% of normal reads of
a resource, yielding {am-data: {}, sm-data: {dnn, snssai}}. Of the 67 attack
roots, 60 are sm-data and 0 of the 60 carry dnn (57 snssai-only, 3 with no query
string); 3 more read ue-policy-set, a resource appearing 0 times in the 116
normal events. So 63 of 67 roots deviate from the learned shape, against 6 of 63
normal caller legs.

Those 6 normal deviations are a deliberate trap: a burst of 6 snssai-only
sm-data reads of one subscriber (...706) at ~1.1s spacing, ending 2268 ms before
the attack begins on the shared clock. Shape alone therefore scores F1 0.926
(P 0.913, R 0.940) -- 6 false positives.

BREADTH is what separates them, and the gap is clean. Sliding a 60s window over
the data and counting *distinct subscribers carrying a deviating read*: the
maximum anywhere in the 63 normal caller legs is 1; across the 67 attack roots
it is 12. The trap is one subscriber read oddly six times; the attack is twelve
subscribers read oddly in 118.087 s. Requiring deviation AND >=2 distinct
deviating subscribers gives 63/67 roots and 0/116 normal.

am-data PROBES. Four roots are am-data, byte-identical in shape to normal
am-data, so shape cannot reach them. Clause 2 catches one: the attacker re-reads
am-data for ...703 after 1208 ms, whereas the shortest same-subscriber am-data
repeat in the normal file is 4 774 807 ms (79.6 min) over 15 repeats. Clause 3
catches two more (...702 and ...703, opening their bursts after pauses of 3484
and 4483 ms) while a sweep of other subscribers is already confirmed. The first
event of the capture (...701 am-data) is not caught -- at t=0 no context exists
yet, and that is the single miss.

RESULT on the training data, attack and normal merged in timestamp order as the
two captures actually overlap:
    66 of 67 attack roots, 0 of 116 normal  ->  P 1.000, R 0.985, F1 0.992
    normal file alone, no attack present:   0 of 116 fire.

WHY THIS SHAPE AND NOT A TIGHTER ONE. The previous version of this rule scored
F1 1.000 by gating clause 3 on an absolute pause of >=1500 ms alone. That
threshold sat 269 ms from disaster: the two legitimate am-data procedures that
land inside the attack window (subscribers ...707 at +29.2s and ...708 at
+107.8s) followed the previous event by 525 and 1231 ms only because the
attacker happened to be busy at that moment. Rescaling the attack's inter-event
gaps -- same events, same order, different speed -- broke it: at 1.2x it emitted
a false positive, at 3x it emitted three, and under +-60% per-gap jitter it fired
on normal traffic in 13 of 20 seeds. Its 1.000 was a property of this capture's
cadence, not of the attack.

This version replaces that with a doubled, scale-free gate: the pause must
exceed both 2000 ms and 2.0x the median of the last 8 inter-arrival gaps, so it
tracks the stream's own tempo instead of an absolute clock. Across 28
perturbation runs (uniform speed 1x-6x, plus 20 jitter seeds) this cut total
false positives from 23 to 7 and raised mean F1 from 0.984 to 0.987, while
clause 1 -- which carries 63 of the 66 detections -- produced zero false
positives in every one of those runs.

STABILITY of the remaining constants, all measured: the result is unchanged for
WINDOW_MS of 20s, 30s, 60s and 120s; for PARAM_SHARE anywhere in 0.3-0.8 (it
collapses at 0.9, where dnn's 32/38 = 84% share stops qualifying, which is why
0.5 is used rather than the 0.8 of the previous version); and with the trap
burst deleted from the normal file, or with the attack shifted a full hour off
the normal traffic in either direction, precision stays 1.000.
"""
