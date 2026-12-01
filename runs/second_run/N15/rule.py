# N15(AM Policy Control) 인터페이스에서 정책 자원 열거(enumeration) 스캔을 탐지하는 규칙

import re
from collections import deque

IFACE = "N15"

# /npcf-am-policy-control/v1/policies             -> 컬렉션
# /npcf-am-policy-control/v1/policies/{polAssoId} -> 개별 자원
_POLICY_PATH = re.compile(r"^/npcf-am-policy-control/v\d+/policies(?:/([^/?]+))?/?$")

# 본문을 바꾸지 않고 자원을 읽어 가는 메서드들
READ_METHODS = ("GET", "HEAD", "OPTIONS", "TRACE")

# 열거를 보는 창 사다리: (창 길이 ms, 정상 최댓값에 얹을 여유).
# 창이 넓을수록 여유를 키워, 빠른 스캔은 좁은 창이 낮은 임계로 잡고
# 느리게 끄는 스캔은 넓은 창이 높은 임계로 잡는다.
WINDOWS = (
    (60000, 2),      # 1 분
    (600000, 3),     # 10 분
    (3600000, 4),    # 1 시간
)


def _resource(event):
    """정책 자원 요청이면 (컬렉션 '*' 또는 polAssoId)를 돌려준다. 아니면 None."""
    path = event.get("path")
    if not isinstance(path, str):
        return None
    m = _POLICY_PATH.match(path.split("?")[0])
    if m is None:
        return None
    return m.group(1) or "*"


def _max_distinct(reads, window_ms):
    """정상 읽기 기록에서 window_ms 안에 들어온 서로 다른 자원 수의 최댓값."""
    best = 0
    for ts, _ in reads:
        seen = {r for t, r in reads if ts - window_ms <= t <= ts}
        best = max(best, len(seen))
    return best


def _advance(win, counts, ts, res, window_ms):
    """슬라이딩 창에 (ts,res)를 넣고 만료분을 빼낸 뒤, 창 안의 distinct 자원 수를 돌려준다."""
    win.append((ts, res))
    counts[res] = counts.get(res, 0) + 1
    while win and ts - win[0][0] > window_ms:
        _, old = win.popleft()
        n = counts.get(old, 0) - 1
        if n <= 0:
            counts.pop(old, None)
        else:
            counts[old] = n
    return len(counts)


def build(train_normal):
    read_methods = set()
    reads = []
    reads_collection = False

    for e in train_normal:
        if e.get("iface") != IFACE:
            continue
        res = _resource(e)
        if res is None:
            continue
        if e.get("method") in READ_METHODS:
            read_methods.add(e.get("method"))
            ts = e.get("ts")
            if ts is not None:
                reads.append((ts, res))
            if res == "*":
                reads_collection = True

    reads.sort()
    # 임계는 상수가 아니라 정상 트래픽의 창별 distinct 최댓값에서 뽑는다.
    # 창마다 deque + 자원별 건수를 따로 들고 가며 건당 상수 시간으로 갱신한다.
    windows = [
        {"span": span, "th": _max_distinct(reads, span) + margin,
         "win": deque(), "counts": {}}
        for span, margin in WINDOWS
    ]
    return {
        "read_methods": read_methods,          # 정상 읽기 메서드 (GET 뿐)
        "reads_collection": reads_collection,  # 정상이 컬렉션을 통째로 읽은 적 있나 (없음)
        "windows": windows,
    }


def detect(event, ctx):
    if event.get("iface") != IFACE:
        return False

    res = _resource(event)
    if res is None:
        return False

    method = event.get("method")
    if method not in READ_METHODS:
        return False

    # (1) 정상 프로파일에 없던 읽기 메서드 - HEAD 로 자원 존재만 떠보는 정탐
    if method not in ctx["read_methods"]:
        return True

    # (2) 컬렉션 통째 읽기 - 정상 AMF 는 자기 UE 의 자원만 지목해서 읽는다
    if res == "*" and not ctx["reads_collection"]:
        return True

    ts = event.get("ts")
    if ts is None:
        return False

    # (3) 창 안에서 서로 다른 정책 자원을 훑는 열거 스캔.
    # 같은 자원을 반복해 읽는 정상 폴링은 distinct 가 늘지 않아 걸리지 않는다.
    # SCP 중계 홉도 같은 자원이라 distinct 를 늘리지 않으므로 따로 제외하지 않는다.
    scan = False
    for w in ctx["windows"]:
        # 어느 창이 걸리든 나머지 창도 갱신은 해 둬야 상태가 어긋나지 않는다.
        if _advance(w["win"], w["counts"], ts, res, w["span"]) >= w["th"]:
            scan = True
    return scan


EVIDENCE = """N15 에서 정상 AMF 가 하는 일과 공격이 하는 일은 '자원을 몇 종이나 읽는가' 에서 갈린다.

신원 필드로는 갈리지 않는다. train_normal 190 건은 전부 user_agent=AMF 이고 와이어 발신자는
(AMF,SCP) 119 건·중계 홉 (SCP,PCF) 71 건뿐인데, attack_root 56 건 중 50 건도
src_nf=AMF·user_agent=AMF 로 똑같다. 나머지 6 건(SMF 3·UDM 1·AMF->PCF 직접 2)은 정상에 없던
홉·NF 라 화이트리스트로 잡고 싶어지지만, 그 조건을 넣은 판과 뺀 판을 임계 네 가지에서
돌려 보니 tp·fp 가 전부 똑같았다. 그 6 건은 이미 스캔 한복판(t=87~96 초)이라 아래 창 신호에
걸린다. 이득이 0 인 화이트리스트는 평가셋에 정상적인 NF 가 하나만 새로 나와도 오탐이 되므로
이번 판에서 덜어냈다.

메서드·자원 분포 (attack_root 56 대 normal 190).
- normal 은 DELETE /policies/{id} 94, POST /policies 88, GET /policies/{id} 8 이다.
  HEAD 0 건, 컬렉션(/policies) 읽기 0 건.
- attack_root 는 56 건이 전부 읽기다. GET /policies/{id} 43, GET /policies 5,
  HEAD /policies/{id} 5, HEAD /policies 3. 정상에 없는 HEAD 8 건과 컬렉션 읽기 8 건을 포함한다.
- 공격이 훑는 id 는 1~12 로 대부분 정상 DELETE 에도 나오는 값이다. id 값 자체로는 갈리지
  않는다. 없는 자원인 900·901·902 도 하드코딩하지 않았고 창 안의 distinct 수로만 걸린다.

읽기의 모양 - 이것이 핵심이다.
- normal 읽기 8 건은 자원 두 개(4, 5)만 반복 폴링한다. 4 를 네 번, 5 를 두 번 연달아 읽는
  식이다. 창을 60 초·600 초·3600 초·86400 초 어느 폭으로 잘라도 distinct 최댓값이 2 이고,
  74,510 초 전 구간을 통틀어 읽은 서로 다른 자원도 2 개뿐이다.
- attack_root 는 96.2 초 동안 id 1,2,3,4,5,6,7,9,10,11,12 와 없는 id 900,901,902,
  그리고 컬렉션까지 15 종을 0.3~4.6 초 간격으로 훑는다. 정상 2 와 공격 15 사이가 넓게 비어 있다.

임계를 어디에 두었나.
창 사다리 (60 초,+2)·(600 초,+3)·(3600 초,+4) 에 build() 가 정상의 창별 distinct 최댓값
(전부 2)을 더해 임계 4·5·6 이 나온다. 상수가 아니라 정상에서 뽑은 값이다.
정상 최댓값에 딱 붙는 3 대신 4 를 고른 것은 재 본 수치 때문이다. 정상 읽기가 훈련과 똑같으면
3 이 56/56(F1 1.000)으로 4 의 55/56(F1 0.991)보다 한 건 낫다. 그러나 정상이 자원 세 개를
폴링하는 구간을 넣어 보면 3 은 오탐 6 건에 F1 0.949 로 떨어지고 4 는 오탐 0 에 F1 1.000 을
지킨다. 정상이 이미 2 까지 올라와 있으니 한 칸 띄우는 쪽이 낫다고 보았다.
3600 초 창은 느린 스캔용이다. 정상의 읽기 다양성이 창 폭과 무관하게 2 로 묶여 있어 오탐
없이 얹을 수 있고, 60 배로 늦춘 스캔에서 탐지가 37 건에서 52 건으로 올라간다.

훈련 데이터 검증 (test_rule.py).
- normal 190 건 발화 0 건이다. 읽기의 창 내 distinct 최댓값이 2 라 임계 4 에 못 미친다.
  같은 ctx 로 두 번 흘려도 오탐 0 으로, 창 상태가 새지 않는다.
- attack_root 56 건을 정상과 시각순 병합해 흘리면 55 건 발화한다. P=1.000 R=0.982 F1=0.991.
- 공격만 콜드 스타트로 흘리면 53/56 이다. 놓치는 것은 스캔의 첫 세 건
  (GET /policies/2, /policies/3, /policies/901)으로, 아직 본 자원이 임계에 못 미쳐
  구조적으로 판정할 수 없는 구간이다. 네 번째 요청부터는 끝까지 전부 잡는다.
- attack_derived 194 건 중 181 건은 N11·N7·N35 등 다른 인터페이스라 규칙 대상이 아니다.
  남는 N15 13 건은 루트와 같은 자원의 SCP 중계라 distinct 를 늘리지 않는다.

일반화 확인 (perturb.py). 모든 변형에서 오탐은 0 이다.
- 콜드 스타트(+1 시간) 53/56, 10 배 느린 스캔 53/56, 30 배 52/56, 60 배 52/56.
- 와이어 발신자를 전부 SCP->PCF 로 바꿔도 53/56 이다. 중계 홉을 따로 걸러내지 않고 창 안의
  distinct 자원 수만 세기 때문이다.
- 자원 id 를 전부 +5000 으로 갈아끼워도 53/56, 정상이 자원 세 개를 폴링해도 53/56 이다.
어느 경우든 놓치는 것은 스캔의 앞 세 건뿐이다.

가입자 id, 포트, 시각 같은 고정 값은 조건에 쓰지 않았다. 읽기 메서드 집합·컬렉션 읽기 여부·
창별 임계는 전부 build() 가 train_normal 에서 뽑는다. detect 는 창 세 개를 deque 와 자원별
건수로 굴려 건당 상수 시간에 끝난다."""
