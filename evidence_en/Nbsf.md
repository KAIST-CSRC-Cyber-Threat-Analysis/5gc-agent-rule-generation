# Nbsf — summary of the Evidence in `rules/generated/Nbsf/rule.py`

> English summary of the Korean `EVIDENCE` string. The Korean original in the rule file is authoritative.

## What separates attack from normal
Identity fields separate nothing: almost all attack requests carry the same `src_nf` and `user_agent` as normal traffic. "GET means attack" is also a trap, because normal traffic contains a lookup burst of the same nature that ends just before the attack starts. Normal traffic is the binding life cycle of the PCF (create, delete, and a few filtered searches on a single lookup key). The attack is read-only: an enumeration sweep over many lookup keys, plus read forms normal traffic never uses and one request that bypasses the proxy.

## Conditions of the rule
Only original requests are judged (`src_nf` not SCP); all three conditions are derived by `build()` from normal traffic.
- **(1) Proxy bypass**: an original request whose `dst_nf` is not SCP.
- **(2) Read form**: a GET whose form is not among those seen in normal traffic (here only the `?ipv4Addr=` filter search). Reads of a single binding and reads of the whole collection are flagged. Single/collection is decided by whether the path is a child of a collection path learned from normal traffic (POST targets and DELETE parents), without assuming ids are numeric.
- **(3) Lookup breadth**: 3 or more distinct lookup keys within the last 60 seconds. `build()` measures the largest breadth in normal traffic (1) and adds a margin of 2 to obtain the threshold 3.

## Counts cited in the Evidence
- Normal 301 events: POST `/pcfBindings` 154, DELETE `/pcfBindings/{id}` 140, GET `/pcfBindings?ipv4Addr=` 7; half are SCP->BSF mirror hops, leaving 153 original requests.
- 63 attack root events, all GET: filter search 53, single id 6, whole collection 4.
- 61 of the 63 root events are `src_nf=PCF`, `user_agent=PCF`; the other 2 claim AMF.
- The 7 normal GETs end 1.2 seconds before the attack burst starts; "GET means attack" would flag them (F1 0.947).
- Rejected idea (binding state): all 14 addresses the attack looked up had appeared in normal POSTs (0 unseen); time since the last POST is 4,779 seconds for normal versus 4,794 seconds for the attack; 36 of 70 normal DELETEs remove ids created before the capture started.
- (1): 153 normal original requests all have `dst_nf=SCP`; 0 exceptions in the 301 normal events, 1 in the attack roots (PCF->BSF direct call).
- (2): unfiltered reads are 0 in the 301 normal events; the attack roots have 6 single reads and 4 collection reads.
- (3): the 7 normal GETs ask about one address only, i.e. 1 distinct lookup key per window over the whole 74,536 seconds; the attack sweeps 14 distinct addresses and 3 binding ids in 113 seconds.
- Time-ordered merged stream: 62/63 roots detected, 0 false positives among 301 normal (precision 1.000, recall 0.984, F1 0.992); 0 alarms on the 29 `attack_derived` mirror hops.
- Threshold 2 gives 63/63, F1 1.000 on the merged stream, but with the attack file alone it also gives 62/63 for windows of 10, 20 and 60 seconds.
- Duplicating the normal lookup burst with another address: threshold 2 gives 6 false positives at burst gaps of 1, 3, 7 seconds, and with a 60-second window up to a 40-second gap (precision 0.913 -> F1 about 0.95); threshold 3 gives 0 false positives for every gap and window. The Evidence describes this as giving up a certain 0.008 on the training data to remove the risk of losing 0.05.
- Window 60 seconds and 20 seconds give the same result (62/63, 0 false positives); the largest gap between attack roots is 6.4 seconds; a 5-second window with threshold 3 drops to 46/63.
- Measured cost: `build()` 0.10ms, `detect()` 0.20us per event.

## Caveats stated in the Evidence
- The 1 missed event is the first request of the sweep. It is identical to a normal lookup in path form, identity and method; only the address value differs. The lookup breadth at that moment is 1, so no breadth-based rule can catch it.
- The extra event caught with threshold 2 depends on a coincidence of this capture (the attack started right after a normal lookup, which supplied the second key); without that adjacency in the evaluation data it disappears.
