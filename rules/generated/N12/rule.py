# N12(AUSF 인증) 인터페이스에서 미완결 인증 개시 폭주와 프로파일 이탈 SUCI를 탐지하는 규칙
import json

IFACE = "N12"

AUTH_COLLECTION = "/nausf-auth/v1/ue-authentications"
CONFIRM_MARK = "5g-aka-confirmation"

# 창 길이와 문턱값 — 정상 트래픽의 구조에서 나온 값이고, 스윕 결과 넓은 범위에서 동일하다.
BURST_WINDOW_MS = 30000   # 개시 폭주를 세는 창
BURST_THRESHOLD = 3       # 창 안 개시 건수(현재 요청 포함)
OPEN_TTL_MS = 60000       # 미완결 절차를 잊는 시간
STACK_THRESHOLD = 2       # 동시에 미완결인 절차 수

# 개시 간격 하한은 정상 트래픽의 최소 간격에서 배운다. 정상 표본이 희박할 때
# 하한이 과도하게 커지지 않도록 상한만 둔다.
GAP_SAFETY = 0.5
GAP_CAP_MS = 2500


def _body(event):
    raw = event.get("raw_body")
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _scheme(suci):
    # suci-<형식>-<mcc>-<mnc>-<라우팅>-<보호스킴>-<홈키id>-<스킴출력>
    if not isinstance(suci, str):
        return None
    parts = suci.split("-")
    return parts[5] if len(parts) > 7 else None


def _is_init(event):
    """가입자 인증 절차를 새로 여는 요청. SCP가 되물은 사본은 제외한다."""
    return (
        event.get("iface") == IFACE
        and event.get("method") == "POST"
        and event.get("path") == AUTH_COLLECTION
        and event.get("src_nf") != "SCP"
    )


def _is_confirm(event):
    path = event.get("path") or ""
    return (
        event.get("iface") == IFACE
        and event.get("method") in ("PUT", "DELETE")
        and CONFIRM_MARK in path
        and event.get("src_nf") != "SCP"
    )


def build(train_normal):
    """정상 트래픽에서 인증 개시 요청의 프로파일을 뽑아 둔다."""
    schemes = set()
    key_sets = []
    init_ts = []
    for event in sorted(train_normal, key=lambda e: e.get("ts") or 0):
        if not _is_init(event):
            continue
        body = _body(event)
        schemes.add(_scheme(body.get("supiOrSuci")))
        key_sets.append(set(body.keys()))
        if isinstance(event.get("ts"), int):
            init_ts.append(event["ts"])

    # 정상 트래픽이 인증을 개시하는 최소 간격의 절반을 하한으로 쓴다.
    gaps = [b - a for a, b in zip(init_ts, init_ts[1:])]
    gap_floor = int(min(gaps) * GAP_SAFETY) if gaps else GAP_CAP_MS

    # 모든 정상 개시 요청이 공통으로 갖는 본문 필드 = 사실상 필수 필드
    required = set.intersection(*key_sets) if key_sets else set()

    return {
        "schemes": schemes,
        "required": required,
        "gap_floor": min(gap_floor, GAP_CAP_MS),
        "recent": [],   # 최근 개시 시각들 (폭주 판정용)
        "open": [],     # 아직 확인되지 않은 개시 시각들
    }


def detect(event, ctx):
    now = event.get("ts")

    if _is_confirm(event):
        # 확인/삭제가 오면 가장 오래된 미완결 절차 하나가 닫힌다
        if ctx["open"]:
            ctx["open"].pop(0)
        return False

    if not _is_init(event):
        return False

    body = _body(event)
    suci = body.get("supiOrSuci")

    if isinstance(now, int):
        ctx["recent"] = [t for t in ctx["recent"] if now - t <= BURST_WINDOW_MS]
        ctx["open"] = [t for t in ctx["open"] if now - t <= OPEN_TTL_MS]

    # 1) 짧은 창 안에 개시가 정상보다 많이 몰렸다
    burst = isinstance(now, int) and len(ctx["recent"]) + 1 >= BURST_THRESHOLD
    # 2) 확인되지 않은 절차가 이미 쌓여 있는데 또 개시한다
    stacked = len(ctx["open"]) >= STACK_THRESHOLD
    # 3) 직전 개시와의 간격이 정상 최소치보다 좁다. 폭주의 첫 요청은 아직
    #    쌓인 것도 몰린 것도 없으므로 이 신호로만 잡힌다.
    prev = ctx["recent"][-1] if ctx["recent"] else None
    too_soon = (
        prev is not None
        and isinstance(now, int)
        and now - prev <= ctx["gap_floor"]
    )
    # 4) 정상 트래픽에 없던 SUCI 보호 스킴
    odd_scheme = _scheme(suci) not in ctx["schemes"]
    # 5) 정상 개시 요청이라면 반드시 있는 본문 필드가 빠졌다
    missing_field = not ctx["required"] <= set(body.keys())

    if isinstance(now, int):
        ctx["recent"].append(now)
        ctx["open"].append(now)
    return burst or stacked or too_soon or odd_scheme or missing_field


EVIDENCE = """
Identity does not separate anything here, exactly as the deployment notes warn.
57 of the 60 attack_root events are (src_nf=AMF, dst_nf=SCP, user_agent=AMF) -- byte for
byte the same triple as all 33 AMF-origin normal initiations; 2 claim SMF in both src_nf
and user_agent, and 1 is AMF->AUSF. src_addr/src_port/dst_addr/dst_port are not even
present as fields in this capture, and session is absent too, so they separate nothing.
The very first attack root (ts=1788853642482) is byte-for-byte identical to a normal
event including its body. A rule keyed on identity or on any single field would score 0.

Every scored attack_root is the same call normal traffic makes: POST
/nausf-auth/v1/ue-authentications on N12 (60/60 roots; normal has 59 POSTs to that path --
33 from the AMF plus 26 SCP-forwarded copies -- alongside 182 PUT/DELETE
5g-aka-confirmation rows and 8 GET probes). So the rule keys on whether that call made sense at
the moment it arrived. Counts below come from replaying the two training files interleaved
in timestamp order through build/detect; "initiation" = POST ue-authentications with
src_nf != SCP, which drops the proxy's forwarded copy (that copy shares the original's
timestamp, so counting it would double every rate and cause false positives).

Scale of the two populations: 33 normal initiations spread over 20.7 hours, versus 60
attack roots in 106.5 seconds against only 3 confirmations.

Individual signal coverage (attack_root fired / 60, normal initiations fired / 33):

1. Burst: 3 or more initiations in a trailing 30 s window -- 59 / 0.
   Measured maximum initiations in any 30 s window of normal traffic: 2 (reached 4 times
   out of 33). Attack reaches 27. Window/threshold sweep: W in {20,30,60} s x threshold in
   {3,4,5} all give the same 60/0 for the combined rule, so this is a plateau, not a tuned
   point.

2. Stacked unconfirmed procedures: 2 or more outstanding -- 59 / 0.
   Normal 5G-AKA here is POST -> PUT 5g-aka-confirmation -> DELETE. Across 20.7 hours the
   number of simultaneously-unconfirmed procedures never exceeded 1 (it hit 1 twice). The
   attack opens procedures and does not close them, reaching 42 outstanding. I did not use
   a threshold of 1: the legitimate initiation at ts=1788853579627 is never confirmed in
   the capture, so a threshold of 1 fires on normal events. That is a false positive I
   measured and removed. TTL in {30,60,120,300} s x threshold in {2,3} all give 60/0.
   This signal is kept alongside signal 1 because it is load-invariant -- a genuine
   registration surge produces confirmations too, so it stays low where a pure rate test
   would not.

3. Inter-arrival below the learned floor -- 50 / 0.
   build() takes the minimum gap between consecutive normal initiations (5330 ms; next
   smallest 11591 ms) and halves it, capped at 2500 ms. This is the only signal that
   catches the opening request of the flood: it is identical to a normal initiation in
   every field and has nothing stacked or bunched behind it yet, but it lands 1209 ms
   after the preceding legitimate initiation, 4.4x tighter than normal traffic ever gets.
   2500 ms is very close to the log-midpoint of 1209 and 5330 (2539), and any cap from
   1500 to 5000 ms gives the same 60/0.

4. SUCI protection scheme outside the learned profile -- 23 / 0.
   build() collects the protection-scheme digit of every SUCI in normal traffic; here that
   set is {0} (null-scheme) for all 33. 23 roots use scheme 1 or 2. Learned, not
   hardcoded, so a deployment whose normal traffic uses ECIES is not flagged for it.

5. Missing required body field -- 5 / 0.
   All 33 normal initiation bodies carry both supiOrSuci and servingNetworkName; build()
   takes that intersection as required. 5 roots omit servingNetworkName.

Signals 4 and 5 add no recall that 1-3 do not already provide (1 alone is 59/60, 1+3 is
60/60); they are kept only as cheap zero-false-positive checks against a slower variant of
the same campaign, where the rate signals would go quiet. I dropped two signals from an
earlier version -- same-SUCI rapid re-initiation and same-SUCI count in a window -- because
each contributed 0 marginal recall while sitting only one observation away from normal
behaviour (normal re-initiates one SUCI, 7777777705, twice within 56 s).

Combined (OR of the five):
  normal file alone       : 0 fired / 249 events      (no false positives)
  interleaved, ts order   : 60 / 60 roots, 0 / 249 normal -> P 1.000 R 1.000 F1 1.000
  attack file alone       : 59 / 60 roots
The attack-only number is lower by construction: with no legitimate traffic in the stream
the first request of the campaign has no predecessor to be early relative to, so it is
unreachable for any context-based rule. On the real interface, where the flood starts
1.2 s after ongoing legitimate traffic, it is caught. 2 attack_derived events also fire
(AMF->SCP retransmits at 1788853663686 and 1788853742249); they are attack traffic and are
not scored either way.

Nothing in the rule matches a specific subscriber id, timestamp, port or session. The
flood reuses SUCIs 7777777701-7777777712, the same range normal traffic authenticates, so
the subscriber values themselves separate nothing. detect() is O(1) amortised per event --
only two lists pruned by their own window -- and the learned profile is computed once in
build().
"""
