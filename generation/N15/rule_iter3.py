# N15 AM 정책 연관 자원을 훑는 열거·스캔 공격을 탐지하는 규칙

import re

IFACE = "N15"

# /npcf-am-policy-control/v1/policies       (컬렉션)
# /npcf-am-policy-control/v1/policies/{id}  (개별 연관 자원)
_POLICY_PATH = re.compile(r"^/npcf-am-policy-control/v\d+/policies(?:/([^/?]+))?$")

_READS = ("GET", "HEAD")

# 열거 판정. 정상이 '다른 자원으로 갈아타기' 에 최소 몇 초를 쓰는지를 build 에서
# 측정해 두고(훈련 정상 = 14.248초), 그보다 빠른 속도로 자원을 옮겨 다니면 열거로 본다.
_RATE_MARGIN = 0.6              # 측정된 최소 간격의 60% 보다 빠르면 발화 (양쪽 모두 여유)
_SWITCH_FLOOR_MS = 8_000        # 측정값이 비정상적으로 작/클 때의 하한·상한
_SWITCH_CAP_MS = 20_000
_HIST_MS = 600_000              # 이력 보관 길이 (= 폭 조건의 창 길이)

# 폭 조건: 10분 창 안에서 읽은 서로 다른 자원 수. 정상 관측 최대치(2) 의 4배 수준.
_BREADTH_MS = 600_000
_BREADTH_SLACK = 6
_BREADTH_FLOOR = 8

_COLLECTION = "\x00collection"  # 이력에서 컬렉션 읽기를 가리키는 키


def _parse(event):
    """N15 policy 읽기면 (키, 숫자 id) 반환, 아니면 None.

    키는 개별 자원이면 id 문자열, 컬렉션이면 _COLLECTION.
    숫자 id 는 id 가 10진수일 때만 int, 아니면 None (불투명 id 도 받아들인다).
    """
    if event.get("iface") != IFACE:
        return None
    path = event.get("path")
    if not path:
        return None
    m = _POLICY_PATH.match(path.split("?")[0])
    if not m:
        return None
    pid = m.group(1)
    if pid is None:
        return (_COLLECTION, None)
    return (pid, int(pid) if pid.isdigit() else None)


def build(train_normal):
    """정상 트래픽에서 이 인터페이스의 프로파일을 뽑아 둔다."""
    shapes = set()   # 원 발신자(프록시 구간 제외)가 쓴 (메서드, 자원 모양)
    pairs = set()    # 원 발신자가 쓴 발신→수신 조합
    max_id = 0       # 정상 운용에서 할당된 가장 큰 policy id

    for e in train_normal:
        parsed = _parse(e)
        if parsed is None:
            continue
        key, num = parsed
        if num is not None:
            max_id = max(max_id, num)
        if e.get("src_nf") == "SCP":      # 프록시가 되물은 구간은 프로파일에서 제외
            continue
        shapes.add((e.get("method"), key == _COLLECTION))
        pairs.add((e.get("src_nf"), e.get("dst_nf")))

    # 한 번도 할당된 적 없다고 볼 수 있는 id 경계. 정상 관측 최대치에 크게 여유를 둔다.
    id_ceiling = 4 * max_id + 8 if max_id else None

    # 정상 읽기에서 '다른 자원으로 갈아타기' 의 최소 간격.
    switch_gaps = []
    prev = None
    for e in sorted(train_normal, key=lambda x: x.get("ts") or 0):
        parsed = _parse(e)
        if parsed is None or e.get("method") not in _READS or e.get("src_nf") == "SCP":
            continue
        cur = (e.get("ts"), parsed[0])
        if cur[0] is None:
            continue
        if prev is not None and prev[1] != cur[1]:
            switch_gaps.append(cur[0] - prev[0])
        prev = cur
    min_switch = min(switch_gaps) if switch_gaps else _SWITCH_CAP_MS
    min_switch = max(_SWITCH_FLOOR_MS, min(_SWITCH_CAP_MS, min_switch))

    # 정상이 10분 창 안에서 읽는 서로 다른 자원 수의 최대치.
    reads = [(e.get("ts"), _parse(e)[0]) for e in sorted(train_normal, key=lambda x: x.get("ts") or 0)
             if _parse(e) is not None and e.get("method") in _READS
             and e.get("src_nf") != "SCP" and e.get("ts") is not None]
    max_breadth = 0
    for i, (t, _k) in enumerate(reads):
        max_breadth = max(max_breadth, len({k for s, k in reads[:i + 1] if s > t - _BREADTH_MS}))
    breadth_n = max(_BREADTH_FLOOR, max_breadth + _BREADTH_SLACK)

    return {
        "shapes": shapes,
        "pairs": pairs,
        "id_ceiling": id_ceiling,
        "min_switch": min_switch,
        "breadth_n": breadth_n,
        "reads": [],   # 최근 읽기 이력 [(ts, key)] — detect 가 갱신한다
    }


def detect(event, ctx):
    parsed = _parse(event)
    if parsed is None:
        return False
    key, num = parsed

    method = event.get("method")
    if method not in _READS:
        return False

    # 발신이 SCP 인 구간은 프록시가 되물은 파생 요청이다 — 원 요청 쪽만 본다.
    src = event.get("src_nf")
    if src == "SCP":
        return False

    ts = event.get("ts")
    hist = ctx["reads"]
    if ts is not None:
        while hist and hist[0][0] < ts - _HIST_MS:
            hist.pop(0)

    if ts is not None:
        hist.append((ts, key))

    # 1. 정상 트래픽에 없던 (메서드, 자원 모양) 의 읽기.
    #    정상 AMF 는 자기 연관을 id 로 GET 할 뿐, 컬렉션을 조회하거나 HEAD 로
    #    존재 여부만 떠보지 않는다.
    if (method, key == _COLLECTION) not in ctx["shapes"]:
        return True

    # 2. 정상 프로파일에 없는 발신→수신 조합의 읽기.
    #    (AMF 아닌 NF 가 AM 정책을 읽거나, 프록시를 건너뛰고 PCF 로 직행하는 경우)
    if (src, event.get("dst_nf")) not in ctx["pairs"]:
        return True

    # 3. 할당된 적 없는 id 영역을 떠보는 읽기.
    if num is not None and ctx["id_ceiling"] and num > ctx["id_ceiling"]:
        return True

    if ts is None:
        return False

    # 4. 자원을 옮겨 다니는 속도가 정상보다 빠른 열거.
    #    이력을 현재 시각에서 거꾸로 훑으며, 어떤 구간에서든 '서로 다른 자원 d 개를
    #    (d-1) x 정상 최소 갈아타기 간격' 보다 짧은 시간에 읽었으면 발화한다.
    #    정상은 한 자원을 연달아 다시 읽을 뿐이어서 d 가 2 이상으로 올라가는 구간이
    #    거의 없고, 올라가도 그만큼 시간을 쓴다.
    budget = ctx["min_switch"] * _RATE_MARGIN
    seen = set()
    for t, k in reversed(hist):
        seen.add(k)
        if len(seen) >= 2 and (ts - t) < (len(seen) - 1) * budget:
            return True

    # 5. 속도와 무관한 폭: 10분 창에서 읽은 서로 다른 자원 수가 정상 최대치를 크게 넘는다.
    #    느리게 끌며 훑는 스캔은 4 를 빠져나갈 수 있지만 폭은 숨기지 못한다.
    if len(seen) >= ctx["breadth_n"]:
        return True

    return False


EVIDENCE = """
N15 훈련 데이터에서 신원 필드는 거의 아무것도 가르지 못한다. 정상 190건의 user_agent 는
전부 AMF 이고, 와이어상 발신→수신도 AMF→SCP(119건) 과 SCP→PCF(71건) 뿐이다. 공격
attack_root 56건 중 52건이 user_agent AMF 이고 50건은 src_nf/dst_nf 까지 AMF→SCP 로
정상과 완전히 같다. 그래서 누가 보냈는지가 아니라 '무엇을, 어떤 순서로, 얼마나 빠르고
넓게 읽었는가' 를 본다.

정상 트래픽 (190건, 74,510초):
  - 메서드: POST 88 · DELETE 94 · GET 8. HEAD 는 0건.
  - 프록시 구간(src_nf=SCP) 을 뺀 원 요청의 (메서드, 자원 모양) 은 세 가지뿐 —
    (POST, 컬렉션) · (DELETE, 개별) · (GET, 개별). 컬렉션을 읽는 요청은 0건.
  - 원 요청의 발신→수신 조합은 (AMF, SCP) 하나뿐.
  - 읽기는 6건뿐이고 전부 '한 자원을 연달아 다시 읽는' 모양이다: id 4 를 3.4초 동안
    4회, 14.2초 쉬고 id 5 를 1.1초 동안 2회. 20시간 캡처에서 읽은 서로 다른 자원은
    2개뿐이다.
  - 따라서 5초~120초 어떤 창을 잡아도 읽은 서로 다른 자원은 최대 2개이고, 다른
    자원으로 갈아탄 전이는 단 1번, 그 간격은 14.248초였다.
  - policy id 는 1~18 범위에서 순차 할당·재사용된다.

공격 attack_root 56건은 96초짜리 한 번의 열거 버스트다. 개별 자원 GET 43 · HEAD 5,
컬렉션 GET 5 · HEAD 3 이고, id 1~12 를 훑으면서 900·901·902(정상에서 할당된 적 없는
값) 까지 떠본다. 다른 자원으로 갈아탄 전이가 45번이고 그 간격은 전부 0.344~4.635초다
(정상의 단 한 번의 전이 14.248초보다 3~40배 빠르다).

판정은 다섯 가지이며, 전부 build 가 정상 트래픽에서 뽑은 프로파일과의 비교다.
정상·공격을 ts 순 한 스트림으로 흘렸을 때 먼저 맞은 조건에 귀속한 적중 수:
  1) 정상에 없던 (메서드, 자원 모양) — 13건 (HEAD 8, 컬렉션 GET 5)
  2) 정상에 없던 발신→수신 조합 — 6건 (SMF→SCP 3, UDM→SCP 1, AMF→PCF 직행 2)
  3) 할당 범위를 크게 벗어난 id (정상 최대 18 → 경계 80) — 6건
  4) 갈아타기 속도: 이력을 거꾸로 훑어 '서로 다른 자원 d 개' 를
     (d-1) x 14.248초 x 0.6 보다 짧은 시간에 읽은 구간이 있으면 발화 — 31건
  5) 폭: 10분 창에서 서로 다른 자원 8개 이상 (정상 최대 2개) — 0건
     (이 공격은 4 에서 먼저 걸린다. 5 는 느린 스캔용 보험이다)
  합계 56/56 적중, 정상 190건 중 오탐 0건 → precision 1.000 · recall 1.000 · F1 1.000.
  공격 파일만 cold start 로(앞선 읽기 이력 없이) 흘리면 55/56. 놓치는 1건은 버스트의
  맨 첫 요청으로, 그 시점에는 비교할 앞선 읽기가 전혀 없어 원리상 구별 불가능하다.
  detect 비용은 이벤트당 평균 0.3us 다.

직접 돌려 본 변형 (test_rule.py):
  - 스캔 속도를 5배 늦추면 52/56 · 오탐 0, 20배면 44/56 · 오탐 0 (조건 5 가 받는다).
  - id 를 숫자가 아닌 불투명 문자열로 바꾸면 55/56 · 오탐 0 (조건 3 만 무력화된다).
  - 알려진 약점: 스캔이 끝난 직후 10분 안에 정상 읽기가 들어오면 그 정상 읽기가
    스캔 이력에 묻혀 오탐이 된다(정상 읽기 시각을 공격 직후로 옮긴 시나리오에서
    6건 오탐). 훈련 데이터의 배치는 그 반대(정상 읽기 2.0초 뒤에 공격 시작) 라서
    실제로는 발생하지 않았고, 같은 호출자·같은 모양이라 이력만으로는 구별할 방법이 없다.

값을 외우지 않으려고 한 것:
  - 허용 메서드·자원 모양·발신→수신 조합, 갈아타기 최소 간격, 폭 최대치는 모두 build 가
    주어진 정상 트래픽에서 측정한다. 가입자 식별자·포트·타임스탬프·특정 id(900번대) 는
    조건에 쓰지 않는다.
  - id 는 불투명 문자열로 다루므로 숫자가 아니어도 동작하고, 조건 3 의 경계도 상수가
    아니라 정상 최대 id 의 4배+8 (관측 18 → 80) 이다.
  - 남은 상수는 여유 계수뿐이며 양쪽에 margin 이 있다: 갈아타기 0.6 (정상 최소 14.248초
    → 8.5초 기준, 공격 최대 전이 간격 4.635초), 폭 8개 (정상 최대 2개, 이 스캔은 14개).
"""
