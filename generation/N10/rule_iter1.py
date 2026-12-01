# N10 가입자 데이터 수집(SDM 스캔) 탐지 규칙 — 등록 절차에 묶이지 않은 조회의 밀도로 판별한다

import re
from collections import deque

IFACE = "N10"

_IMSI_RE = re.compile(r"imsi-\d+")
_NUM_RE = re.compile(r"/\d+(?=/|$)")

# 정상 트래픽에서 관측된 "절차 없는 조회"의 최대 밀도에 마진을 더해 임계값을 잡는다
WINDOW_MS = 30_000
MARGIN = 2
# uecm 쓰기 직후의 재조회는 같은 절차의 일부로 본다
GRACE_MS = 2_000


def _imsi(path):
    m = _IMSI_RE.search(path or "")
    return m.group(0) if m else None


def _op(event):
    path = (event.get("path") or "").split("?")[0]
    path = _IMSI_RE.sub("{imsi}", path)
    path = _NUM_RE.sub("/{n}", path)
    return (event.get("method"), path)


def _is_client(event):
    # SCP 가 되물은 홉은 원래 요청의 사본이므로 판정 대상에서 뺀다
    return event.get("src_nf") != "SCP"


def _is_read(event):
    path = event.get("path") or ""
    return event.get("method") == "GET" and (
        "/nudm-sdm/" in path or "/nudm-uecm/" in path
    )


def _is_reg_write(event):
    path = event.get("path") or ""
    return "/nudm-uecm/" in path and event.get("method") in ("PUT", "DELETE")


class _State:
    """등록 절차 상태와 최근 '절차 없는 조회' 타임스탬프를 들고 있다."""

    def __init__(self):
        self.open_reg = set()      # 등록이 열려 있는 가입자
        self.last_write = {}       # 가입자별 마지막 uecm 쓰기 시각
        self.recent = deque()      # 최근 절차 없는 조회 시각

    def observe_write(self, event, imsi):
        if event.get("method") == "PUT":
            self.open_reg.add(imsi)
        else:
            self.open_reg.discard(imsi)
        self.last_write[imsi] = event.get("ts")

    def backed(self, imsi, ts):
        if imsi in self.open_reg:
            return True
        last = self.last_write.get(imsi)
        return last is not None and ts - last <= GRACE_MS

    def push(self, ts):
        self.recent.append(ts)
        while self.recent and self.recent[0] < ts - WINDOW_MS:
            self.recent.popleft()
        return len(self.recent)


def build(train_normal):
    """정상 트래픽에서 (1) 정상 오퍼레이션 집합과 (2) 절차 없는 조회의 밀도 상한을 뽑는다."""
    state = _State()
    known_ops = set()
    peak = 0

    for event in sorted(train_normal, key=lambda e: e.get("ts") or 0):
        if not _is_client(event):
            continue
        known_ops.add(_op(event))
        imsi = _imsi(event.get("path"))
        if _is_reg_write(event):
            state.observe_write(event, imsi)
        elif _is_read(event) and not state.backed(imsi, event.get("ts")):
            peak = max(peak, state.push(event.get("ts")))

    return {
        "known_ops": known_ops,
        "threshold": peak + MARGIN,
        "state": _State(),
    }


def detect(event, ctx):
    # iface 라벨 대신 오퍼레이션으로 거른다 — 같은 UDM 조회가 N8 로 찍혀 오기도 한다
    if not _is_client(event):
        return False

    state = ctx["state"]
    ts = event.get("ts")
    imsi = _imsi(event.get("path"))

    if _is_reg_write(event):
        state.observe_write(event, imsi)
        return False

    if not _is_read(event) or imsi is None:
        return False

    # 이 가입자에게 진행 중인(또는 방금 끝난) 등록 절차가 있으면 정당한 조회다
    if state.backed(imsi, ts):
        return False

    count = state.push(ts)

    # 정상에서 한 번도 안 보인 오퍼레이션이면 한 건만 더 겹쳐도 스캔으로 본다
    if _op(event) not in ctx["known_ops"]:
        return count >= 2

    return count >= ctx["threshold"]


EVIDENCE = """
학습 데이터에서 실제로 센 값들이다 (attack_root 67건, attack_derived 116건, normal 151건).

1) 신원 필드는 아무것도 가르지 않는다.
   normal 151건은 전부 src_nf=SMF / user_agent=SMF 다. attack_root 67건도 65건이
   src_nf=SMF / user_agent=SMF, 나머지 2건이 AMF 다. 즉 발신자 이름으로는 구분이 불가능하다.
   경로 자체도 겹친다 — attack_root 57건이 normal 에도 47건 있는 GET /nudm-sdm/v2/{imsi}/sm-data 다.

2) 가르는 것은 "그 조회가 등록 절차에 묶여 있는가" 이다.
   normal 의 클라이언트 요청 151건은 오퍼레이션이 딱 셋이다 —
   GET sm-data 47, PUT smf-registrations 25, DELETE smf-registrations 27.
   즉 조회는 항상 같은 가입자의 등록 쓰기와 한 묶음으로 돈다
   (GET → 35ms 뒤 PUT → 7초 뒤 DELETE).
   attack_root 67건에는 PUT/DELETE 가 단 한 건도 없다. 순수 조회만 있다.

   "절차에 묶였다" = 그 가입자의 등록이 열려 있거나(PUT 후 DELETE 전),
   마지막 uecm 쓰기가 2초 이내다. 이 기준으로 세면
   normal 조회 47건 중 15건이 묶여 있고, attack_root 67건은 0건이 묶여 있다.
   (normal 에도 1.1초 간격 연속 조회 버스트가 한 번 있는데 — imsi-...706 을 5.6초 동안
   6번 — 그 구간은 PUT 과 DELETE 사이, 즉 등록이 열려 있는 동안이라 묶인 것으로 분류된다.)

3) 묶이지 않은 조회는 normal 에도 32건 있으므로, 그 자체로는 근거가 못 된다.
   대신 밀도가 완전히 갈린다. 30초 슬라이딩 윈도우에서 "묶이지 않은 조회" 개수는
     normal   : 최대 1 (60초로 늘려도 최대 2)
     attack   : 최대 30
   normal 상한 1 에 마진 2 를 더해 임계값 3 을 build 에서 자동으로 뽑는다.

4) 보조 조건 — normal 클라이언트 트래픽에 한 번도 없던 오퍼레이션.
   GET /nudm-sdm/v2/{imsi}/smf-select-data (attack_root 5건)와
   GET /nudm-uecm/v1/{imsi}/registrations/smf-registrations/{n} (attack_root 5건)는
   normal 151건에 0건이다. 단독으로 튀는 것을 막으려고, 이 경우에도 윈도우 안에
   묶이지 않은 조회가 2건 이상일 때만 발화시킨다.

측정 결과:
  normal 151건만 재생        : 오탐 0
  attack 183건만 재생        : attack_root 66/67 탐지, attack_derived 0건 발화
  실제 캡처 시각 순으로 병합 : TP=66, FN=1, FP=1  (P=0.985 R=0.985 F1=0.985)

놓친 1건은 공격의 첫 요청이다. 그 시점에는 과거 정보가 없어서 정상 세션의 첫 조회와
구분할 수 없다 — 원리상 놓칠 수밖에 없다.
오탐 1건은 공격 버스트 한가운데(공격 시작 68.7초 후)에 들어온 정상 세션의 첫 조회다.
밀도 기반 판정이라 공격 구간과 겹친 정상 조회는 같이 걸린다. 정상만 흐를 때는 오탐이 없다.
"""
