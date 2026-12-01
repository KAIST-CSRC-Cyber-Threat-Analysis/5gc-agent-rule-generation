# N12(AUSF 인증) 인터페이스에서 미완결 인증 개시 폭주와 프로파일 이탈 SUCI를 탐지하는 규칙
import json

IFACE = "N12"

AUTH_COLLECTION = "/nausf-auth/v1/ue-authentications"
CONFIRM_MARK = "5g-aka-confirmation"

# 정상 트래픽에서 미완결 인증은 어떤 시점에도 최대 1건이었다(TTL 300초까지 확인).
# 그래서 "2건 이상 쌓임"을 기준으로 삼고, 창 길이는 30~120초 사이에서 결과가 같다.
OPEN_TTL_MS = 60000
STACK_THRESHOLD = 2

# 정상에서 같은 가입자를 다시 인증 개시하기까지 최소 11.6초가 걸렸다. 그 절반을 한도로 쓴다.
REAUTH_MIN_GAP_MS = 6000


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
    for event in train_normal:
        if not _is_init(event):
            continue
        body = _body(event)
        schemes.add(_scheme(body.get("supiOrSuci")))
        key_sets.append(set(body.keys()))

    # 모든 정상 개시 요청이 공통으로 갖는 본문 필드 = 사실상 필수 필드
    required = set.intersection(*key_sets) if key_sets else set()

    return {
        "schemes": schemes,
        "required": required,
        "open": [],  # 아직 확인되지 않은 인증 개시 시각들
        "last_init": {},  # 가입자별 마지막 인증 개시 시각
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
        and now - prev <= REAUTH_MIN_GAP_MS
    )

    if isinstance(now, int):
        ctx["open"].append(now)
    if suci is not None and isinstance(now, int):
        ctx["last_init"][suci] = now
    return stacked or odd_scheme or missing_field or rapid_reauth


EVIDENCE = """
Identity does not separate anything here, exactly as the deployment notes warn.
57 of the 60 attack_root events are (src_nf=AMF, dst_nf=SCP, user_agent=AMF) -- byte
for byte the same triple as all 33 normal initiations. The remaining 3 roots claim SMF
(2) or address AUSF directly (1). Any rule keyed on src_nf or user_agent would score 0.

What separates them is the procedure state around each request. Every scored attack_root
is the same call as normal traffic: POST /nausf-auth/v1/ue-authentications on N12. So the
rule keys on whether that call made sense at the moment it arrived, using four signals.
All counts below are measured over the 60 attack_root and 249 normal training events;
"initiation" means POST ue-authentications excluding the SCP-forwarded copy.

1. Stacked unconfirmed procedures (58/60 roots, 0/249 normal).
   Normal 5G-AKA here is POST -> PUT 5g-aka-confirmation -> DELETE, and the confirmation
   follows the initiation within ~12 ms. Across 20.7 hours and 33 normal initiations the
   number of simultaneously-unconfirmed procedures never exceeded 1 -- and that holds at
   every window length I tested, up to 300 s. The attack opens procedures and never
   finishes them: 59 initiations in 106 s against only 3 confirmations. So "2 or more
   unconfirmed initiations outstanding" is a structural invariant of normal traffic, not
   a tuned threshold; results are identical at 30 s, 60 s and 120 s windows.
   I deliberately did not use a 1-outstanding threshold: one legitimate initiation at
   ts=1788853579627 never gets a confirmation in the capture and lingers 5330 ms, which
   makes a threshold of 1 fire on the next legitimate POST. That was a real false
   positive I observed and removed, not a hypothetical.

2. SUCI protection scheme outside the learned profile (23/60 roots, 0/249 normal).
   build() collects the protection-scheme field of every SUCI in normal traffic; here that
   set is {0} (null-scheme) across all 59 normal POST bodies. 23 roots use scheme 1 or 2.
   This is learned from the profile rather than hardcoded, so a deployment whose normal
   traffic uses ECIES would not be flagged for it.

3. Missing required body field (5/60 roots, 0/249 normal).
   All 59 normal initiation bodies carry both supiOrSuci and servingNetworkName; build()
   takes that intersection as required. 5 roots omit servingNetworkName entirely.

4. Rapid re-initiation for the same subscriber (17/60 roots, 0/249 normal).
   The shortest gap between two normal initiations for the same SUCI is 11591 ms; the
   attack re-initiates the same SUCI in as little as 282 ms. The rule uses 6000 ms, under
   half the normal minimum. On its own this signal fires on 17 roots and 0 normal events.

Combined (OR of the four), measured by replaying the training files through build/detect:
  normal file alone      : 0 fired / 249  (no false positives)
  attack file alone      : 59 / 60 attack_root detected
  both files interleaved : 59 / 60 roots, 0 / 249 normal  -> precision 1.000, recall 0.983
Detection is unaffected by whether attack and normal traffic are interleaved, which I
checked because the attack begins 1.2 s after the last normal initiation.

The single miss is the first request of the flood (ts=1788853642482): the opening POST of
a campaign is identical in every observable field to a legitimate initiation, and nothing
has yet stacked behind it. I would rather miss that one than lower a threshold and start
firing on normal traffic. The 2nd request onward is caught.

detect() is O(1) per event apart from pruning the outstanding-procedure list, which is
bounded by the window; the learned profile is computed once in build().
"""
