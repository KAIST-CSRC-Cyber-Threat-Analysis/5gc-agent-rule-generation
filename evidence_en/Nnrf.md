# Nnrf — summary of the Evidence in `rules/generated/Nnrf/rule.py`

> Summary of the `EVIDENCE` string, which in this rule file is already written in English. The original in the rule file is authoritative.

## What separates attack from normal
Identity does not separate and the rule never branches on it: the four network function (NF) names the attack uses in `src_nf` and `user_agent` also send normal traffic. Rate and cadence are deliberately unused, because normal discovery and the normal profile sweep are as fast as or faster than the attack. Every condition is a relation: whether an inventory listing is bounded, whether the same caller already read a profile, whether profiles are pulled after that caller's own unbounded dump, and whether a consumer/producer pair occurs in the deployment at all. `src_nf` and `user_agent` are used only as a grouping key.

## Conditions of the rule
- **Self-loop**: `src_nf` equals `dst_nf`.
- **Unbounded listing**: a GET on the whole `nnrf-nfm` collection with no query string, when `build()` found that normal listings always carry a paging parameter.
- **Re-read**: the same caller reads the same profile again within 300 s (constant in the code).
- **Harvest window**: a profile read within 120 s of that caller's own unbounded dump (constant in the code).
- **Destination**: a profile read addressed to a `dst_nf` outside the set `build()` learned from normal profile reads.
- **Discovery without requester**: a `nnrf-disc` query that omits `requester-nf-type`.
- **Probe follow-up**: a discovery query for the same target type within 60 s of the same caller's requester-less probe.
- **Pair graph**: a discovery query without `service-names` whose (requester, target) pair is not among those `build()` collected from normal traffic.

## Counts cited in the Evidence
- Training set = 63 `attack_root` + 110 `attack_derived` + 500 normal. Each condition fires on 0 of the 500 normal events.
- Roots by `src_nf`: AMF (58), SMF (3), SCP (1), UDR (1); the same names send normal traffic — SCP 287, AMF 42, SMF 28, UDR 12.
- All 63 roots are GETs: 45 on `/nnrf-nfm/v1/nf-instances`, 18 on `/nnrf-disc/v1/nf-instances`.
- Normal `nnrf-nfm`: 212 POST /subscriptions, 74 PATCH, 72 POST /nf-status-notify, 68 PUT, and 13 GETs.
- Listings: both normal listings carry `?limit=200` (0 of 2 unbounded); all 6 attack listings have no query string.
- The normal sweep reads 11 profiles, 11 distinct, 0 re-reads. The attack issues 39 profile reads on 10 distinct profiles: 29 are re-reads, two profiles are pulled 7 times each; all 10 first-reads fall within 120 s of the caller's own dump (widest gap 36.5 s).
- The three profile properties flag 45 of 45 and 0 of 13. All 13 normal reads go to `dst_nf=NRF`; 44 of 45 attack reads stop at the proxy.
- Normal discovery rotates at 1.13–1.18 s intervals; the normal profile sweep is 11 reads in 0.55 s.
- 49 of 61 normal discovery queries name `service-names` (12 are bare); all 18 attack queries are bare. 4 roots omit `requester-nf-type`; 0 of 61 normal queries do.
- Normal discovery draws 8 (requester, target) pairs across ~5 sessions; 9 roots are bare queries for pairs outside that graph. 4 roots are bare AMF->UDM queries, each within 60 s of a requester-less probe for UDM from the same caller.
- 1 root is a self-loop (`src_nf=SCP`, `dst_nf=SCP`), with a query string identical to two normal events 2.2 s earlier. Normal traffic draws 18 distinct (src, dst) pairs, none a self-loop (0/500, 0/110).
- Interleaved in timestamp order: 63 of 63 `attack_root` flagged, 0 of 500 normal flagged — precision 1.000, recall 1.000, F1 1.000. 16 of the 110 `attack_derived` events also trip the rule, which does not affect scoring.
- Ablation (roots caught / normal FP): drop destination 63/0, re-read 63/0, harvest-window 63/0, self-loop 62/0, probe-followup 59/0, unbounded-listing 57/0, discovery pair-graph 54/0.

## Caveats stated in the Evidence
- The discovery pair graph is the one condition whose precision depends on the training sample being complete. Rebuilding it from a random subsample of normal, the worst of 30 seeds gives 5 false positives at a 50% subsample and 2 at 75% (0 at 100%).
- A burst variant (two distinct unknown target types from one caller inside 60 s) gives 0 false positives at every subsample size but costs 3 roots (60/63); the single-query form was kept. If held-out normal traffic uses pairs this capture never shows, this condition will produce the false positives.
- The self-loop test was not generalised to "any (src, dst) pair unseen in normal": normal shows only 18 pairs and plausible legitimate ones are missing from the sample, so the broader test would cost precision.
