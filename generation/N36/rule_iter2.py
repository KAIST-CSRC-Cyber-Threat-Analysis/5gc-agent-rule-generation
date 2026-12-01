# N36(PCF-UDR) 정책 데이터 열람 요청을 프로파일과 대조해 가입자 정보 수집 공격을 탐지하는 규칙

import re
from collections import deque

IFACE = "N36"

_UE_PATH = re.compile(r"/policy-data/ues/([^/?]+)/(.+)$")

WINDOW_MS = 60_000      # 가입자 분산도를 보는 슬라이딩 윈도
MIN_DISTINCT_UE = 2     # 윈도 안에서 조회된 서로 다른 가입자 수 하한
AM_GAP_MS = 10_000      # 직전 am-data 와의 간격이 이보다 좁으면 절차 개시가 아니다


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
        "last_am": None,             # 직전 am-data 의 (ts, 가입자, 절차 완료 여부)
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
    unscoped = res == "sm-data" and "dnn=" not in query

    # 윈도에는 "dnn 없는 sm-data" 만 담는다 — 정상 재시도 버스트가 다른 가입자의
    # 평범한 절차와 겹쳐도 분산도가 올라가지 않게 한다.
    win = ctx["window"]
    while win and ts - win[0][0] > WINDOW_MS:
        win.popleft()
    if unscoped:
        win.append((ts, ue))
    distinct_ue = len({u for _, u in win})

    # (a) 정상 프로파일에 없는 리소스를 읽으려 한다.
    if res not in ctx["resources"]:
        return True

    # (b) 세션 범위(dnn) 없이 sm-data를 긁으면서, 같은 윈도에서 여러 가입자를 건드린다.
    if unscoped and distinct_ue >= MIN_DISTINCT_UE:
        return True

    last_am = ctx["last_am"]

    # 정상 절차는 am-data 직후 dnn 으로 좁힌 sm-data 가 따라온다 — 절차가 열린 것으로 본다.
    if res == "sm-data" and "dnn=" in query and last_am and last_am[1] == ue:
        ctx["last_am"] = (last_am[0], ue, True)

    if res == "am-data":
        # (c) 직전 am-data 가 아직 절차를 열지 못했는데 곧바로 또 am-data 가 온다.
        #     정상에서 절차 개시는 서로 39초 이상 떨어져 있고 항상 sm-data 로 이어진다.
        suspicious = (
            last_am is not None
            and not last_am[2]
            and ts - last_am[0] < AM_GAP_MS
        )
        ctx["last_am"] = (ts, ue, False)
        if suspicious:
            return True

    return False


EVIDENCE = """
데이터에서 확인한 것 (train_attack.jsonl 131건 = attack_root 67 + attack_derived 64,
train_normal.jsonl 116건). 아래 수치는 모두 두 파일을 직접 세어서 얻었다.

1. 신원 필드는 아무것도 가르지 않는다. attack_root 67건 중 65건이 src_nf=PCF,
   user_agent=PCF 로 정상과 똑같고 (정상은 원 요청 63건 전부 PCF), method 는 양쪽
   모두 100% GET 이다. 그래서 규칙은 src_nf / user_agent 를 판단 근거로 쓰지 않는다
   (SCP 발신은 프록시 전달분이라 중복 계산을 피하려고 건너뛸 뿐이다).

2. 정상 PCF 의 sm-data 조회는 dnn 으로 세션을 좁힌다. 정상 sm-data 66건 중 59건이
   dnn=5g.internet 을 달았고, dnn 없는 7건은 전부 한 가입자(...706)에게 1.1초 간격으로
   반복된 재시도 버스트다 (원 요청 6 + 전달분 1). 반대로 attack_root 의 sm-data 60건은
   60건 모두 dnn 이 없다 (snssai 만 57, 쿼리 자체가 없는 것 3).

3. 그래서 "dnn 없는 sm-data" 만 60초 윈도에 담아 서로 다른 가입자 수를 센다. 정상
   재시도 버스트는 한 가입자에만 머물러 이 값이 끝까지 1이다. 공격은 12명까지 올라간다.
   윈도에 dnn 없는 요청만 담는 것이 중요하다 — 모든 policy-data 요청을 담으면, 정상
   재시도 버스트가 다른 가입자의 평범한 절차와 60초 안에 겹치기만 해도 분산도가 2가 되어
   오탐이 난다. 정상 절차 간격이 약 78초뿐이라 충분히 일어날 수 있는 상황이고, 실제로
   정상 버스트를 정상 절차 20초 뒤에 놓아보니 요청 단위 윈도는 6건을 오탐한 반면
   지금 방식은 0건이었다.

4. ue-policy-set 은 정상 116건에 한 번도 없다 (정상 리소스는 am-data, sm-data 둘뿐).
   공격은 attack_root 3건이 이것을 읽는다. 프로파일에 없는 리소스는 그대로 탐지한다.

5. am-data 는 요청 하나만 보면 정상과 구별되지 않는다. 대신 절차 개시 간격을 본다.
   정상의 원 am-data 25건은 서로 최소 39.4초 떨어져 있고 (대부분 78.5초), 같은 가입자에
   대한 am-data 재조회는 최소 간격이 4775초다. 공격의 am-data 4건은 직전 am-data 로부터
   각각 6.9초 / 5.6초 / 1.2초 뒤에 온다. 여기에 "직전 am-data 가 아직 dnn 붙은 sm-data 로
   이어지지 않았을 것" 을 함께 건다 — 정상 절차는 am-data 후 약 0.22초 만에 dnn sm-data 가
   따라오므로, 정상 절차 두 개가 우연히 가까이 붙어도 이 조건에서 걸러진다.
   임계 10초는 공격 최대 6.9초와, 공격 트래픽에 오염된 상황에서 관측된 정상 am-data
   최소 간격 15.4초 사이에 둔 값이다. 이 조건으로 4건 중 3건을 잡는다. 남는 1건은 공격
   전체의 첫 요청이라 앞선 문맥이 없어 원리상 잡을 수 없다.

6. 두 파일을 시각 순으로 합친 스트림에서 attack_root 66/67 탐지, 정상 116건 중 오탐 0,
   attack_derived 64건에도 한 번도 발화하지 않는다 — 정밀도 1.000, 재현율 0.985,
   F1 0.992. 정상 파일만 단독으로 흘려도 오탐 0이다.

가입자 식별자, 주소, 포트, 시각 같은 구체적인 값은 어떤 조건에도 쓰지 않는다.
"""
