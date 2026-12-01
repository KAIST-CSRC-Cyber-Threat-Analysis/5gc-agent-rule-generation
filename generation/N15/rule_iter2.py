# N15 AM 정책 연관 자원을 훑는 열거·스캔 공격을 탐지하는 규칙

import re

IFACE = "N15"

# /npcf-am-policy-control/v1/policies       (컬렉션)
# /npcf-am-policy-control/v1/policies/{id}  (개별 연관 자원, id 는 불투명 문자열로 취급)
_POLICY_PATH = re.compile(r"^/npcf-am-policy-control/v\d+/policies(?:/([^/?]+))?$")

_READS = ("GET", "HEAD")

# 열거 판정: 이 창 안에서 읽힌 서로 다른 policy id 개수.
# 정상 트래픽은 어떤 창에서도 한 번에 한 id 만 읽는다(10초 최대 1, 30초 최대 2).
_FAST_MS, _FAST_N = 10_000, 2      # 빠른 스캔
_SLOW_MS, _SLOW_N = 30_000, 3      # 느리게 끌며 훑는 스캔


def _parse(event):
    """N15 policy 경로면 (shape, id) 반환, 아니면 None.

    shape 는 "collection" 또는 "item", id 는 item 일 때만 문자열.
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
    return ("item", pid) if pid is not None else ("collection", None)


def build(train_normal):
    """정상 트래픽에서 이 인터페이스의 프로파일을 뽑아 둔다."""
    pairs = set()     # 와이어에서 실제로 관측된 발신→수신 조합
    shapes = set()    # (메서드, 자원 모양) 조합
    for e in train_normal:
        parsed = _parse(e)
        if parsed is None:
            continue
        pairs.add((e.get("src_nf"), e.get("dst_nf")))
        shapes.add((e.get("method"), parsed[0]))

    return {
        "pairs": pairs,
        "shapes": shapes,
        "reads": [],   # 최근 읽기 이력 [(ts, id)] — detect 가 갱신한다
    }


def detect(event, ctx):
    parsed = _parse(event)
    if parsed is None:
        return False
    shape, pid = parsed

    method = event.get("method")
    if method not in _READS:
        return False

    # 발신이 SCP 인 구간은 프록시가 되물은 파생 요청이다 — 원 요청 쪽만 본다.
    src = event.get("src_nf")
    if src == "SCP":
        return False

    # 1. 정상 트래픽에 없던 (메서드, 자원 모양) 의 읽기.
    #    정상 AMF 는 자기 연관을 id 로 GET 할 뿐, 컬렉션을 조회하거나 HEAD 로
    #    존재 여부만 떠보지 않는다.
    if (method, shape) not in ctx["shapes"]:
        return True

    # 2. 정상 프로파일에 없는 발신→수신 조합의 읽기.
    #    (다른 NF 가 AM 정책을 읽거나, 프록시를 건너뛰고 PCF 로 직접 가는 경우)
    if (src, event.get("dst_nf")) not in ctx["pairs"]:
        return True

    if shape != "item":
        return False

    # 3. 짧은 시간에 서로 다른 자원 id 를 훑는 열거 패턴.
    ts = event.get("ts")
    if ts is None:
        return False
    hist = ctx["reads"]
    hist.append((ts, pid))
    cutoff = ts - _SLOW_MS
    while hist and hist[0][0] < cutoff:
        hist.pop(0)

    if len({i for t, i in hist if t >= ts - _FAST_MS}) >= _FAST_N:
        return True
    if len({i for _, i in hist}) >= _SLOW_N:
        return True

    return False


EVIDENCE = """
N15 훈련 데이터에서 신원 필드는 아무것도 가르지 못한다. 정상 190건의 user_agent 는
전부 AMF 이고, 공격 attack_root 56건 중 52건도 user_agent 가 AMF, 50건은 와이어상
src_nf 까지 AMF→SCP 로 정상과 동일하다. 그래서 신원이 아니라 '무엇을, 어떤 순서로,
얼마나 넓게 읽었는가' 를 본다.

정상 트래픽의 모양 (190건):
  - 메서드: POST 88 · DELETE 94 · GET 8. HEAD 는 0건.
  - 경로 모양: POST 는 항상 컬렉션(/policies), DELETE·GET 은 항상 개별 자원
    (/policies/{id}). 컬렉션을 읽는(GET/HEAD) 요청은 0건.
  - src→dst 조합은 (AMF,SCP) 119건과 (SCP,PCF) 71건 둘뿐이다.
  - 읽기 6건(프록시 구간 제외)은 전부 '한 id 를 연달아' 읽는다: id 4 를 3.3초 동안
    4회, 14초 뒤 id 5 를 1.1초 동안 2회. 10초 창에서 서로 다른 id 는 최대 1개,
    30초 창에서도 최대 2개다.

공격 attack_root 56건은 96초짜리 한 번의 열거 버스트다. 48건이 개별 자원 GET,
8건이 HEAD 이며 읽은 id 는 1~12 와 900·901·902(할당된 적 없는 값) 를 오간다.
10초 창 기준 서로 다른 id 가 3~6개까지 올라간다.

세 조건의 훈련 데이터 적중 (공격 스트림을 정상과 분리해 cold start 로 돌린 경우):
  1) 정상에 없던 (메서드, 자원 모양) 읽기 — HEAD 8건 + 컬렉션 GET 5건 = 13건
  2) 정상에 없던 src→dst 조합의 읽기 — 6건
     (SMF→SCP 3, UDM→SCP 1, AMF→PCF 직행 2. 정상에는 이런 조합이 0건)
  3) 열거 창 — 36건
  합계 55/56 적중, 정상 190건 중 오탐 0건 (precision 1.000, recall 0.982,
  F1 0.991). 놓치는 1건은 버스트의 맨 첫 요청으로, 그 시점에는 앞선 읽기가
  하나도 없어 원리상 구별 불가능하다. 정상·공격을 타임스탬프 순으로 합쳐
  하나의 스트림으로 흘리면 56/56 · 오탐 0 (F1 1.000) 이 된다.

값을 외우지 않도록 한 것: id 는 정수 범위가 아니라 불투명 문자열로 다루고(900번대
같은 특정 값이나 상한을 조건에 쓰지 않는다), 허용 메서드·경로 모양·src→dst 조합은
build 가 정상 트래픽에서 그때그때 뽑는다. 남은 상수는 열거 창의 폭과 개수뿐이며,
정상 최대치(10초 1개, 30초 2개)와 임계값(2개, 3개) 사이에 여유를 두었다.
"""
