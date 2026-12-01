# N7(npcf-smpolicycontrol) 정책 ID 열거(enumeration) 공격을 탐지하는 룰
import re
from collections import deque

IFACE = "N7"

# /npcf-smpolicycontrol/v1/sm-policies            -> 컬렉션 조회 (id 그룹 None)
# /npcf-smpolicycontrol/v1/sm-policies/{polId}    -> 개별 정책 조회
_SM_POLICY = re.compile(r"^/npcf-smpolicycontrol/v\d+/sm-policies(?:/([^/?]+))?/?$")

FAST_WINDOW_MS = 20_000     # 조밀한 스윕
SLOW_WINDOW_MS = 300_000    # 느린 스텔스 스캔
SLOW_MIN_IDS = 4
STICKY_MS = 120_000         # 한 번 스윕이 확인되면 그 이후 조회도 같은 공격으로 본다


def _policy_ref(event):
    """sm-policy 조회면 (id or None) 을, 아니면 False 를 돌려준다."""
    if event.get("method") != "GET":
        return False
    m = _SM_POLICY.match(event.get("path") or "")
    if m is None:
        return False
    return m.group(1)


def build(train_normal):
    """정상 트래픽에서 '동시에 조회되는 서로 다른 정책 수'의 상한을 학습한다."""
    gets = []
    for e in train_normal:
        ref = _policy_ref(e)
        if ref is False or ref is None:
            continue
        gets.append((e["ts"], ref))
    gets.sort()

    # 정상 트래픽이 한 FAST_WINDOW 안에서 만지는 최대 서로 다른 정책 ID 수
    baseline = 0
    for i, (t_i, _) in enumerate(gets):
        seen = set()
        for t_j, id_j in gets[: i + 1]:
            if t_i - t_j <= FAST_WINDOW_MS:
                seen.add(id_j)
        baseline = max(baseline, len(seen))

    return {
        "fan_threshold": max(2, baseline + 1),
        "recent": deque(),      # (ts, policy_id) — SLOW_WINDOW 동안 보관
        "alert_until": None,
    }


def detect(event, ctx):
    ref = _policy_ref(event)
    if ref is False:
        return False

    ts = event["ts"]

    # 컬렉션 전체 조회: 정상 트래픽에 단 한 번도 없다. 곧바로 공격.
    if ref is None:
        ctx["alert_until"] = ts + STICKY_MS
        return True

    recent = ctx["recent"]
    recent.append((ts, ref))
    while recent and ts - recent[0][0] > SLOW_WINDOW_MS:
        recent.popleft()

    fast_ids = {pid for t, pid in recent if ts - t <= FAST_WINDOW_MS}
    slow_ids = {pid for _, pid in recent}

    hit = len(fast_ids) >= ctx["fan_threshold"] or len(slow_ids) >= SLOW_MIN_IDS

    if not hit and ctx["alert_until"] is not None and ts <= ctx["alert_until"]:
        hit = True

    if hit:
        ctx["alert_until"] = ts + STICKY_MS
    return hit


EVIDENCE = """
N7 인터페이스에서 정상과 공격을 가르는 것은 신원이 아니라 '조회의 폭'이다.

먼저 신원 필드를 확인했다. attack_root 56건 중 54건의 src_nf/user_agent 는 SMF 로,
정상 301건 전부와 똑같다. 나머지 2건은 AMF 를 사칭한다. 즉 src_nf 나 user_agent 를
읽는 규칙은 아무것도 가르지 못한다.

메서드 분포를 보면 정상 301건은 POST /sm-policies 생성 154건, POST
/sm-policies/{id}/delete 140건, 그리고 GET 7건이다. attack_root 56건은 전부 GET 이다
(개별 정책 52건, 컬렉션 목록 4건). 하지만 'GET 이면 공격'으로 잡으면 정상 GET 7건이
오탐이 되어 정밀도 0.889 에 그친다.

결정적인 차이는 조회가 향하는 정책 ID 의 다양성이다.
- 정상 GET 7건은 전부 단 하나의 ID(4)를 향한다. 20.7시간 74,535초 전체 캡처에서
  GET 이 만진 서로 다른 정책 ID 는 1개뿐이다. 창 길이를 30초·120초·600초·3600초로
  바꿔가며 재봐도 한 창 안의 서로 다른 ID 수의 최대값은 항상 1이었다. 이것은 방금
  만든 자기 세션을 되읽는(read-back) 패턴으로, 실제로 그 7건은 POST /sm-policies
  생성 1.7초 뒤에 5.5초 동안 몰려 있다.
- 공격은 99초 동안 14개의 서로 다른 ID(1,2,3,4,5,6,8,9,10,11,12 와 존재하지도 않는
  900,901,902)를 훑고, 여기에 컬렉션 목록 조회 4건을 더한다.

그래서 build() 는 정상 트래픽에서 한 창 안의 최대 서로 다른 조회 ID 수를 재고
(측정값 1), 그 위 threshold(=2)를 잡는다. detect() 는 20초 창 안에서 서로 다른 정책
ID 가 threshold 이상 조회되면 공격으로 본다. 컬렉션 목록 조회는 정상에 0건이므로
단독으로 공격이다. 느리게 훑는 변종을 위해 300초 창에 서로 다른 ID 4개 이상이라는
2차 조건을 두었는데, 정상의 최대값이 1이라 여유가 크다.

'최근 생성이 없는 GET' 같은 규칙도 검토했다가 버렸다. 공격 파일의 derived 이벤트를
보면 공격이 진행되는 도중(t=37.2초)에도 정상적인 POST /sm-policies 생성이 계속
일어난다. 생성 근접성으로는 갈리지 않는다.

훈련 데이터 전체(정상 301건 + 공격 190건)를 타임스탬프 순으로 합쳐 흘려보낸 결과:
attack_root 56건 중 54건 탐지, 정상 301건 중 오탐 0건 — 정밀도 1.000, 재현율 0.964,
F1 0.982. 놓친 2건은 스윕의 맨 처음 두 이벤트로, 둘 다 ID 4 를 연속 조회한 것이라
그 시점까지의 정보만으로는 정상 read-back 과 구분되지 않는다. 세 번째 이벤트에서
ID 5 로 옮겨가는 순간부터 끝까지 전부 탐지된다.
""".strip()
