# N36(PCF-UDR) 정책 데이터 열람 요청을 프로파일과 대조해 가입자 정보 수집 공격을 탐지하는 규칙

import re
from collections import deque

IFACE = "N36"

_UE_PATH = re.compile(r"/policy-data/ues/([^/?]+)/(.+)$")

WINDOW_MS = 60_000      # 가입자 분산도를 보는 슬라이딩 윈도
MIN_DISTINCT_UE = 2     # 윈도 안에서 조회된 서로 다른 가입자 수 하한


def _parse(event):
    """(가입자키, 리소스, 쿼리스트링) 추출. policy-data 요청이 아니면 None."""
    path = event.get("path") or ""
    m = _UE_PATH.search(path)
    if not m:
        return None
    ue, rest = m.group(1), m.group(2)
    res, _, query = rest.partition("?")
    return ue, res, query


def build(train_normal):
    resources = set()
    for e in train_normal:
        p = _parse(e)
        if p:
            resources.add(p[1])
    return {
        "resources": resources,      # 정상 트래픽에서 관측된 리소스 집합
        "window": deque(),           # (ts, ue) — 최근 WINDOW_MS 동안의 조회
    }


def detect(event, ctx):
    if event.get("iface") != IFACE:
        return False
    # 와이어상 SCP가 보낸 것은 프록시의 전달분이다. 원 요청만 본다.
    if event.get("src_nf") == "SCP":
        return False
    parsed = _parse(event)
    if not parsed:
        return False
    ue, res, query = parsed

    ts = event.get("ts") or 0
    win = ctx["window"]
    while win and ts - win[0][0] > WINDOW_MS:
        win.popleft()
    win.append((ts, ue))
    distinct_ue = len({u for _, u in win})

    # (a) 정상 프로파일에 없는 리소스를 읽으려 한다.
    if res not in ctx["resources"]:
        return True

    # (b) 세션 범위(dnn) 없이 sm-data를 긁으면서, 같은 윈도에서 여러 가입자를 건드린다.
    if res == "sm-data" and "dnn=" not in query and distinct_ue >= MIN_DISTINCT_UE:
        return True

    return False


EVIDENCE = """
데이터에서 확인한 것 (train_attack.jsonl 131건 중 attack_root 67건, train_normal.jsonl 116건).

1. 신원 필드는 아무것도 가르지 않는다. attack_root 67건 중 65건이 src_nf=PCF /
   user_agent=PCF 로 정상 116건과 완전히 동일하다. method 도 양쪽 다 전부 GET 이다.
   그래서 src_nf / user_agent 는 규칙에서 읽지 않는다.

2. 정상 PCF 의 sm-data 조회는 항상 dnn 으로 범위를 좁힌다. 정상 116건 중 sm-data
   조회 66건은 dnn=5g.internet 를 붙인 것이 59건이고, dnn 이 없는 것은 7건
   (imsi-...706 한 명에게 1.1초 간격으로 반복된 재시도 버스트 6건 + 그 전달분 1건)뿐이다.
   반대로 attack_root 67건 중 60건이 dnn 없는 sm-data 조회다
   (snssai 만 붙은 것 57건, 쿼리 자체가 없는 것 3건).

3. 그 7건의 정상 예외는 한 가입자에만 머무른다. 그래서 60초 윈도 안에서 조회된
   서로 다른 가입자 수를 같이 본다. 정상 파일만 흘려보면 이 값은 63개 요청 중
   52개가 1, 11개가 2 이고 최대가 2다 (가입자당 절차가 약 78초씩 떨어져 있다).
   위 재시도 버스트 구간에서는 1이다. 공격 파일만 흘려보면 최대 12까지 올라간다.
   "dnn 없는 sm-data" + "윈도 내 서로 다른 가입자 2명 이상" 두 조건을 함께 걸면
   attack_root 60/67 이 걸리고 정상 오탐은 0/116 이다.

4. ue-policy-set 은 정상 116건에 한 번도 나오지 않는다. 공격에서는 attack_root
   3건이 이 리소스를 읽는다. 그래서 정상 프로파일에 없는 리소스는 그 자체로 탐지한다
   (정상에서 관측된 리소스는 am-data, sm-data 둘뿐이다).

5. 두 조건을 합치면 두 파일을 시각 순으로 합친 스트림에서 attack_root 63/67 탐지,
   정상 0/116 오탐 — 정밀도 1.000, 재현율 0.940, F1 0.969.
   놓치는 4건은 모두 am-data 조회로, 정상 am-data 조회와 요청 자체로는 구별되지 않는다
   (정상도 절차마다 am-data 를 한 번 읽는다). 이것까지 잡으려면 윈도 분산도만으로
   (서로 다른 가입자 3명 이상) 탐지해야 하는데, 그러면 공격이 진행되는 동안 섞여 있던
   정상 요청 5건이 윈도 오염 때문에 같이 걸려 tp=63 fp=5, 정밀도 0.926, F1 0.933 으로
   떨어졌다. 그래서 넣지 않았다.

6. 같은 스트림에서 규칙이 attack_derived 64건에 대해서는 한 번도 발화하지 않는다.

전달분(attack_derived)은 src_nf=SCP 이거나 N36 이 아니어서 규칙이 보지 않는다.
가입자 식별자, 포트, 시각 같은 구체적인 값은 조건에 쓰지 않는다.
"""
