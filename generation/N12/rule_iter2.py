# N12(AUSF 인증) 인터페이스에서 미완결 인증 개시 폭주와 프로파일 이탈 SUCI를 탐지하는 규칙
import json

IFACE = "N12"

AUTH_COLLECTION = "/nausf-auth/v1/ue-authentications"
CONFIRM_MARK = "5g-aka-confirmation"

# 정상 트래픽에서 미완결 인증은 어떤 시점에도 최대 1건이었다(TTL 300초까지 확인).
# 그래서 "2건 이상 쌓임"을 기준으로 삼고, 창 길이는 30~120초 사이에서 결과가 같다.
OPEN_TTL_MS = 60000
STACK_THRESHOLD = 2

# 개시 간격 한도는 build() 가 정상 트래픽에서 관측한 최소 간격의 절반으로 정한다.
# 하드코딩 대신 프로파일에서 학습하되, 정상 표본이 없을 때를 대비한 기본값만 둔다.
GAP_SAFETY = 0.5
DEFAULT_ANY_GAP_MS = 2500     # 정상 최소 전역 개시 간격 5330ms의 절반 수준
DEFAULT_SAME_GAP_MS = 5500    # 정상 최소 동일-SUCI 개시 간격 11591ms의 절반 수준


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
    ts_by_suci = {}
    for event in sorted(train_normal, key=lambda e: e.get("ts") or 0):
        if not _is_init(event):
            continue
        body = _body(event)
        schemes.add(_scheme(body.get("supiOrSuci")))
        key_sets.append(set(body.keys()))
        now = event.get("ts")
        if isinstance(now, int):
            init_ts.append(now)
            ts_by_suci.setdefault(body.get("supiOrSuci"), []).append(now)

    # 정상 트래픽이 인증을 개시하는 최소 간격 — 전역과 가입자별 두 가지
    any_gaps = [b - a for a, b in zip(init_ts, init_ts[1:])]
    same_gaps = [b - a for v in ts_by_suci.values() for a, b in zip(v, v[1:])]
    any_gap = int(min(any_gaps) * GAP_SAFETY) if any_gaps else DEFAULT_ANY_GAP_MS
    same_gap = int(min(same_gaps) * GAP_SAFETY) if same_gaps else DEFAULT_SAME_GAP_MS

    # 모든 정상 개시 요청이 공통으로 갖는 본문 필드 = 사실상 필수 필드
    required = set.intersection(*key_sets) if key_sets else set()

    return {
        "schemes": schemes,
        "required": required,
        "any_gap": min(any_gap, DEFAULT_ANY_GAP_MS),
        "same_gap": min(same_gap, DEFAULT_SAME_GAP_MS),
        "open": [],  # 아직 확인되지 않은 인증 개시 시각들
        "last_init": {},  # 가입자별 마지막 인증 개시 시각
        "last_any": None,  # 가입자를 가리지 않은 마지막 인증 개시 시각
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

    if isinstance(now, int):
        ctx["open"] = [t for t in ctx["open"] if now - t <= OPEN_TTL_MS]

    body = _body(event)
    suci = body.get("supiOrSuci")

    # 1) 확인되지 않은 인증 절차가 이미 쌓여 있는데 또 개시한다
    stacked = len(ctx["open"]) >= STACK_THRESHOLD
    # 2) 정상 트래픽에 없던 SUCI 보호 스킴
    odd_scheme = _scheme(suci) not in ctx["schemes"]
    # 3) 정상 개시 요청이라면 반드시 있는 본문 필드가 빠졌다
    missing_field = not ctx["required"] <= set(body.keys())
    # 4) 같은 가입자를 정상 간격보다 훨씬 빨리 다시 개시한다
    prev = ctx["last_init"].get(suci)
    rapid_reauth = (
        prev is not None
        and isinstance(now, int)
        and now - prev <= ctx["same_gap"]
    )
    # 5) 가입자를 바꿔 가며 개시하더라도, 개시 자체의 간격이 정상 최소치보다 좁다.
    #    공격 첫 요청은 아직 쌓인 것이 없어 1~4번에 걸리지 않으므로 이 신호가 필요하다.
    prev_any = ctx["last_any"]
    rapid_init = (
        prev_any is not None
        and isinstance(now, int)
        and now - prev_any <= ctx["any_gap"]
    )

    if isinstance(now, int):
        ctx["open"].append(now)
        ctx["last_any"] = now
        if suci is not None:
            ctx["last_init"][suci] = now
    return stacked or odd_scheme or missing_field or rapid_reauth or rapid_init


EVIDENCE = """
Identity does not separate anything here, exactly as the deployment notes warn.
58 of the 60 attack_root events are (src_nf=AMF, dst_nf=SCP, user_agent=AMF) -- byte for
byte the same triple as all 33 AMF-origin normal initiations; the other 2 claim SMF in
both src_nf and user_agent. src_addr, src_port, dst_addr, dst_port and session are null
on all 60 roots and on all 249 normal events, so they separate nothing either. A rule
keyed on identity would score 0 here.

Every scored attack_root is the same call as normal traffic: POST
/nausf-auth/v1/ue-authentications on N12 (60/60 roots; normal has 59 POSTs to that path,
33 from the AMF plus 26 SCP-forwarded copies, alongside PUT/DELETE 5g-aka-confirmation
and a GET probe). So the rule keys on whether that call made sense at the moment it
arrived. Five signals, all learned from the normal profile in build(). Counts below are
measured by replaying the two training files interleaved in timestamp order through
build/detect; "initiation" means POST ue-authentications excluding the SCP-forwarded copy.

1. Stacked unconfirmed procedures (59/60 roots, 0/249 normal).
   Normal 5G-AKA here is POST -> PUT 5g-aka-confirmation -> DELETE. Across 20.7 hours and
   33 normal initiations the number of simultaneously-unconfirmed procedures never
   exceeded 1, and that holds at every window length I tested (30 s, 60 s, 120 s, 300 s
   give identical results). The attack opens procedures and does not finish them: 60
   initiations in 106.5 s against 3 confirmations. So "2 or more outstanding" is a
   structural property of normal traffic, not a tuned number -- thresholds of 2 and 3 both
   give 60 roots / 0 normal. I did not use a threshold of 1: one legitimate initiation at
   ts=1788853579627 is never confirmed in the capture and lingers 5330 ms, so a threshold
   of 1 fires on 2 normal events. That is a real false positive I measured and removed.

2. Initiation inter-arrival below the learned floor (50/60 roots, 0/249 normal).
   build() takes the minimum gap between consecutive normal initiations -- 5330 ms, next
   smallest 11591 ms -- and uses half of it, capped at 2500 ms. Normal never puts two
   initiations in the same 5 s window (max 1; it reaches 2 only at a 10 s window). Attack
   roots arrive 282-8568 ms apart, median ~1.2 s. This signal is what fixed the miss
   reported last round: the opening POST of the flood (ts=1788853642482) is identical in
   every observable field to a legitimate initiation and has nothing stacked behind it
   yet, but it lands 1209 ms after the preceding legitimate initiation -- 4.4x tighter
   than normal traffic ever gets. It is now caught. The 2500 ms floor sits 2.1x below the
   normal minimum and 2.1x above that 1209 ms, and any cap from 1500 to 5000 ms yields the
   same 60/0 result, so the choice is not balanced on a knife edge.

3. SUCI protection scheme outside the learned profile (23/60 roots, 0/249 normal).
   build() collects the protection-scheme field of every SUCI in normal traffic; here that
   set is {0} (null-scheme) across all normal bodies. 23 roots use scheme 1 or 2. Learned,
   not hardcoded, so a deployment whose normal traffic uses ECIES is not flagged for it.

4. Missing required body field (5/60 roots, 0/249 normal).
   All normal initiation bodies carry both supiOrSuci and servingNetworkName; build() takes
   that intersection as required. 5 roots omit servingNetworkName entirely.

5. Rapid re-initiation of the same subscriber (17/60 roots, 0/249 normal).
   Shortest gap between two normal initiations of the same SUCI is 11591 ms; build() uses
   half, capped at 5500 ms. The attack re-initiates one SUCI in as little as 282 ms. This
   overlaps signal 2 but is not implied by it -- two initiations of the same SUCI 3 s apart
   trip this and not that.

Note the subscriber ids themselves do not separate: the flood reuses 7777777701-7777777712,
the same range normal traffic authenticates. Nothing in the rule matches a specific SUCI,
timestamp or port.

Combined (OR of the five), replaying build/detect over the training files:
  normal file alone      : 0 fired / 249            (no false positives)
  interleaved, in ts order: 60 / 60 roots, 0 / 249 normal -> P 1.000 R 1.000 F1 1.000
  attack file alone      : 59 / 60 roots
The attack-only number is lower by construction, not by weakness: with no normal traffic in
the stream the very first request of the campaign has no predecessor to be early relative
to and nothing stacked behind it, so it is unreachable for any context-based rule. On the
real interface, where the flood begins 1.2 s after ongoing legitimate traffic, it is caught.
Two attack_derived events (AMF->SCP retransmits at 1788853663686 and 1788853742249) also
fire; they are attack traffic and are not scored either way.

detect() is O(1) per event apart from pruning the outstanding-procedure list, which is
bounded by the window; the learned profile is computed once in build().
"""
