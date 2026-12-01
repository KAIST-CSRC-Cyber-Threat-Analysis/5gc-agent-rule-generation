# N36(PCF-UDR) 정책 데이터 열람 요청을 정상 프로파일과 대조해 가입자 정보 수집 공격을 탐지하는 규칙

import re
from collections import deque

IFACE = "N36"

_UE_PATH = re.compile(r"/policy-data/ues/([^/?]+)/(.+)$")

WINDOW_MS = 60_000          # 가입자 분산도를 보는 슬라이딩 윈도
MIN_DISTINCT_UE = 2         # 윈도 안에서 조회된 서로 다른 가입자 수 하한
AM_GAP_MS = 10_000          # 직전 am-data 와의 간격이 이보다 좁으면 절차 개시가 아니다
PENDING_MS = 60_000         # 절차가 열린 채로 유효하다고 보는 시간
REVISIT_SAFETY = 8          # 정상 최소 재조회 간격을 이 배수로 나눠 임계로 쓴다
REVISIT_CAP_MS = 600_000    # 재조회 임계의 상한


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
    links = set()
    last_am = {}
    revisits = []
    for e in sorted(train_normal, key=lambda x: x.get("ts") or 0):
        if e.get("iface") != IFACE:
            continue
        links.add((e.get("src_nf"), e.get("dst_nf")))
        p = _parse(e)
        if not p:
            continue
        resources.add(p[1])
        # 같은 가입자 am-data 재조회 간격 — 원 요청(프록시 전달분 제외)만 센다
        if p[1] == "am-data" and e.get("src_nf") != "SCP":
            ts = e.get("ts") or 0
            if p[0] in last_am:
                revisits.append(ts - last_am[p[0]])
            last_am[p[0]] = ts

    # 정상에서 관측된 최소 재조회 간격을 안전계수로 나눈 값이 "너무 이른 재조회" 임계.
    # 정상에 재조회 사례가 하나도 없으면 근거가 없으므로 이 조건 자체를 끈다.
    revisit_ms = min(REVISIT_CAP_MS, min(revisits) // REVISIT_SAFETY) if revisits else 0

    return {
        "resources": resources,     # 정상 트래픽에서 관측된 리소스 집합
        "links": links,             # 정상 트래픽에서 관측된 (발신, 수신) 쌍
        "revisit_ms": revisit_ms,   # 같은 가입자 am-data 재조회 하한
        "window": deque(),          # (ts, ue) — 최근 WINDOW_MS 동안의 무범위 조회
        "last_am_ue": None,         # 직전 am-data 를 낸 가입자
        "am": {},                   # 가입자 -> [am-data 시각, 절차 완료 여부]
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

    # (b) 프록시를 거치지 않거나 정상에 없던 발신·수신 조합이다.
    if (event.get("src_nf"), event.get("dst_nf")) not in ctx["links"]:
        return True

    # (c) 세션 범위(dnn) 없이 sm-data를 긁으면서, 같은 윈도에서 여러 가입자를 건드린다.
    if unscoped and distinct_ue >= MIN_DISTINCT_UE:
        return True

    am = ctx["am"].get(ue)

    # 정상 절차는 am-data 직후 dnn 으로 좁힌 sm-data 가 따라온다 — 절차가 열린 것으로 본다.
    if res == "sm-data" and "dnn=" in query and am:
        am[1] = True

    # (d) 절차를 열지 못한 am-data 뒤에 그 가입자의 무범위 sm-data 가 따라온다.
    if unscoped and am and not am[1] and ts - am[0] < PENDING_MS:
        return True

    if res == "am-data":
        last_ue = ctx["last_am_ue"]
        last = ctx["am"].get(last_ue) if last_ue is not None else None
        # (e) 직전 am-data 가 아직 절차를 열지 못했는데 곧바로 또 am-data 가 온다.
        burst = last is not None and not last[1] and ts - last[0] < AM_GAP_MS
        # (f) 같은 가입자의 am-data 를 정상 재조회 간격보다 훨씬 이르게 다시 읽는다.
        revisit = am is not None and ts - am[0] < ctx["revisit_ms"]

        ctx["am"][ue] = [ts, False]
        ctx["last_am_ue"] = ue
        if burst or revisit:
            return True

    return False


EVIDENCE = """
데이터에서 확인한 것 (train_attack.jsonl 131건 중 N36 은 attack_root 67 + attack_derived 10,
나머지 54건은 다른 인터페이스의 배경 트래픽이다. train_normal.jsonl 은 전부 N36 116건).
아래 수치는 모두 두 파일을 직접 세어서 얻었다.

1. 신원 필드는 아무것도 가르지 않는다. attack_root 67건 중 64건이 src_nf=PCF, dst_nf=SCP,
   user_agent=PCF 로 정상 원 요청 63건과 완전히 같고, method 는 양쪽 모두 100% GET 이다.
   그래서 규칙은 src_nf / user_agent 를 단독 판단 근거로 쓰지 않는다.

2. 정상 PCF 의 sm-data 조회는 dnn 으로 세션을 좁힌다. 정상 sm-data 66건 중 59건이
   dnn=5g.internet 을 달았고, dnn 없는 7건은 전부 한 가입자(...706)에게 1.1초 간격으로
   반복된 재시도 버스트다 (원 요청 6 + 전달분 1). 반대로 attack_root 의 sm-data 60건은
   60건 모두 dnn 이 없다 (snssai 만 57, 쿼리 자체가 없는 것 3).

3. 그래서 (c) "dnn 없는 sm-data" 만 60초 윈도에 담아 서로 다른 가입자 수를 센다. 정상
   재시도 버스트는 한 가입자에만 머물러 이 값이 끝까지 1이다. 공격은 12명까지 올라간다.
   윈도/임계값을 15·30·60·120·300초 × 2·3·4명으로 훑어보니 임계 2명은 어느 윈도에서도
   무범위 sm-data 공격 60건을 모두 잡고 정상 오탐이 0이었다 (3명이면 2건을 놓친다).
   윈도에 dnn 없는 요청만 담는 것이 중요하다 — 모든 policy-data 요청을 담으면 정상
   재시도 버스트가 다른 가입자의 평범한 절차와 60초 안에 겹치기만 해도 분산도가 2가 되어
   오탐이 난다. 정상 절차 간격이 31~157초뿐이라 충분히 일어날 수 있는 상황이고, 실제로
   정상 버스트를 정상 절차 20초 뒤에 놓아보니 요청 단위 윈도는 6건을 오탐한 반면
   지금 방식은 0건이었다.

4. (a) ue-policy-set 은 정상 116건에 한 번도 없다 (정상 리소스는 am-data, sm-data 둘뿐).
   공격은 attack_root 3건이 이것을 읽는다. 프로파일에 없는 리소스는 그대로 탐지한다.

5. (b) 정상 N36 의 (발신, 수신) 조합은 PCF->SCP 63건과 SCP->UDR 53건, 두 가지뿐이다.
   공격에는 UDM->SCP 2건과 프록시를 건너뛴 PCF->UDR 1건이 있다. 이 배치는 모든 SBI
   트래픽이 SCP 를 거치므로 프로파일에 없는 조합은 그 자체로 이상이다. (이 3건은 (c) 에도
   걸리지만, 조합 검사는 공격이 속도를 늦춰도 남는 신호라 따로 둔다.)

6. am-data 는 요청 하나만 보면 정상과 구별되지 않는다. 대신 절차 문맥을 본다. 정상
   am-data 25건은 25건 모두 210~230ms 뒤에 같은 가입자의 dnn 붙은 sm-data 로 이어진다 —
   예외 0건이다. 공격 am-data 4건은 4건 모두 끝내 이어지지 않는다. 이 "열렸는데 닫히지
   않은 절차" 를 축으로 세 조건을 건다.
   (d) 절차를 열지 못한 am-data 뒤 60초 안에 그 가입자의 무범위 sm-data 가 오면 탐지.
       정상의 무범위 버스트는 직전 am-data 가 4816초 전이라 이 조건에 닿지 않는다.
   (e) 직전 am-data 가 아직 안 닫혔는데 10초 안에 또 am-data 가 온다. 정상 원 am-data 는
       서로 최소 31.4초 떨어져 있고 (대부분 78.5초), 공격은 6.9초 / 5.6초 / 1.2초 간격이다.
   (f) 같은 가입자 재조회 간격 — 정상에서 한 가입자의 am-data 가 다시 읽히는 간격은 15번
       관측되며 최솟값이 4774.8초다 (4개 수집 회차 모두 ...701 부터 번호순으로 한 번씩
       훑고 끝나며, 회차 안에서 같은 가입자를 다시 읽는 일은 0건이다). 공격은 같은
       가입자를 442.6초 / 298.0초 / 1.2초 만에 다시 읽는다. build 에서 정상의 최소
       재조회 간격을 안전계수 8로 나눈 값(이 데이터에서는 596.9초, 상한 600초)을 임계로
       삼으므로, 배치처가 더 빠른 주기로 돌면 임계도 같이 좁아진다.
   이전 판은 공격 전체의 첫 요청 — 앞선 am-data 문맥이 없는 ...701/am-data — 을 놓쳤는데,
   이 요청은 442.6초 전에 같은 가입자의 정상 am-data 가 있으므로 (f) 가 잡는다.

7. 두 파일을 시각 순으로 합친 스트림에서 attack_root 67/67 탐지, 정상 116건 중 오탐 0,
   attack_derived 에도 한 번도 발화하지 않는다 — 정밀도 1.000, 재현율 1.000, F1 1.000.
   정상 파일만 단독으로 흘려도 오탐 0이다. 공격 파일만 단독으로 흘리면 (정상 이력이 전혀
   없는 상황) 66/67 인데, 놓치는 1건은 공격의 첫 요청 하나뿐이다 — (d) 덕분에 그 뒤의
   무범위 sm-data 는 다른 가입자가 등장하기 전에도 잡힌다. (d) 가 없던 판은 같은 조건에서
   64/67 이었고, 합친 스트림의 탐지가 마침 옆에 있던 정상 버스트에 기대고 있었다.

8. 흔들어 본 결과. 공격 전체를 -2 / +0.25 / +1 / +3 / +10 시간 옮겨 정상과 다시 섞으면
   (f) 가 근거로 삼던 "442.6초 전 같은 가입자 조회" 가 사라져 첫 요청 1건을 놓치지만
   나머지 66건은 그대로 잡히고 오탐은 다섯 경우 모두 0이었다 (F1 0.992). 정상 재시도
   버스트를 정상 절차 뒤 1 / 5 / 20 / 60초 자리로 옮겨봐도 오탐 0이다. 정상 파일을
   +100 / +300 / +600초 어긋나게 겹쳐 회차 주기를 인위적으로 촘촘하게 만든 경우, 그
   트래픽으로 build 를 다시 돌리면 재조회 임계가 12.5 / 37.5 / 75초로 같이 좁아져
   오탐이 0으로 유지된다. 다만 build 가 보는 정상 프로파일과 실제 흐르는 정상 트래픽의
   주기가 다르면 (f) 는 오탐을 낼 수 있다 — 프로파일을 그대로 두고 100초 간격으로 겹친
   스트림을 흘리면 25건이 오탐이었다. 지금 데이터에서 이 위험이 낮다고 보는 근거는,
   회차 안에서 같은 가입자를 다시 읽는 일이 0건이고 회차 사이 간격이 최소 79분이라
   임계 597초와 8배 차이가 난다는 점이다. 같은 겹침 실험에서 (c) 가 정상 버스트 1~6건에
   오탐을 내기도 했는데, 이는 진행 중인 스캔의 윈도 안에 정상 무범위 재시도가 들어온
   경우다. 두 요청은 필드상 완전히 동일해서 이 경우는 원리적으로 가를 수 없다.

가입자 식별자, 주소, 포트, 시각 같은 구체적인 값은 어떤 조건에도 쓰지 않는다.
"""
