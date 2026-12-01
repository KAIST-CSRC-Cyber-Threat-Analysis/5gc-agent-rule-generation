# N10 가입자 데이터 수집(SDM 스캔) 탐지 규칙 — 등록 절차에 묶이지 않은 조회의 간격으로 판별한다

import re
from collections import deque

IFACE = "N10"

_IMSI_RE = re.compile(r"imsi-\d+")
_NUM_RE = re.compile(r"/\d+(?=/|$)")

# uecm 쓰기 직후의 재조회는 같은 절차의 일부로 본다
GRACE_MS = 2_000
# 정상에서 관측된 최소 간격의 절반을 임계값으로 쓴다 (아래 SAFETY 로 나눈다)
SAFETY = 2.0
FALLBACK_GAP_MS = 10_000
MAX_GAP_MS = 20_000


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
    """등록 절차 상태와 '절차에 묶이지 않은 조회'의 최근 이력을 들고 있다."""

    def __init__(self):
        self.open_reg = set()    # 등록이 열려 있는 가입자
        self.last_write = {}     # 가입자별 마지막 uecm 쓰기 시각
        self.last_loose = None   # 마지막 '묶이지 않은 조회' 시각 (가입자 무관)
        self.last_loose_by = {}  # 가입자별 마지막 '묶이지 않은 조회' 시각

    def observe_write(self, event, imsi):
        if event.get("method") == "PUT":
            self.open_reg.add(imsi)
        else:
            self.open_reg.discard(imsi)
        self.last_write[imsi] = event.get("ts")

    def backed(self, imsi, ts):
        """이 조회가 그 가입자의 등록 절차에 묶여 있는가."""
        if imsi in self.open_reg:
            return True
        last = self.last_write.get(imsi)
        return last is not None and ts - last <= GRACE_MS

    def note_loose(self, imsi, ts):
        self.last_loose = ts
        self.last_loose_by[imsi] = ts


def _loose_gaps(events):
    """정상 트래픽을 재생해 '묶이지 않은 조회'끼리의 간격을 모은다."""
    state = _State()
    any_gaps = []
    same_gaps = []

    for event in sorted(events, key=lambda e: e.get("ts") or 0):
        if not _is_client(event):
            continue
        ts = event.get("ts")
        imsi = _imsi(event.get("path"))
        if _is_reg_write(event):
            state.observe_write(event, imsi)
            continue
        if not _is_read(event) or imsi is None or ts is None:
            continue
        if state.backed(imsi, ts):
            continue
        if state.last_loose is not None:
            any_gaps.append(ts - state.last_loose)
        prev_same = state.last_loose_by.get(imsi)
        if prev_same is not None:
            same_gaps.append(ts - prev_same)
        state.note_loose(imsi, ts)

    return any_gaps, same_gaps


def build(train_normal):
    """정상 트래픽에서 (1) 정상 오퍼레이션 집합과 (2) 묶이지 않은 조회의 최소 간격을 뽑는다."""
    any_gaps, same_gaps = _loose_gaps(train_normal)

    def limit(gaps):
        if not gaps:
            return FALLBACK_GAP_MS
        return max(1_000, min(MAX_GAP_MS, int(min(gaps) / SAFETY)))

    return {
        "known_ops": {_op(e) for e in train_normal if _is_client(e)},
        "gap_any": limit(any_gaps),
        "gap_same": limit(same_gaps),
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

    if not _is_read(event) or imsi is None or ts is None:
        return False

    # 이 가입자에게 진행 중인(또는 방금 끝난) 등록 절차가 있으면 정당한 조회다
    if state.backed(imsi, ts):
        return False

    gap_any = None if state.last_loose is None else ts - state.last_loose
    prev_same = state.last_loose_by.get(imsi)
    gap_same = None if prev_same is None else ts - prev_same

    state.note_loose(imsi, ts)

    # 절차에 묶이지 않은 조회가 정상 간격보다 촘촘하게 이어지면 스캔이다
    if gap_any is not None and gap_any <= ctx["gap_any"]:
        return True
    if gap_same is not None and gap_same <= ctx["gap_same"]:
        return True
    # 정상에 없던 오퍼레이션은 더 느슨한 간격에서도 스캔으로 본다
    if _op(event) not in ctx["known_ops"]:
        return gap_any is not None and gap_any <= 3 * ctx["gap_any"]
    return False


EVIDENCE = """
학습 데이터에서 실제로 센 값들이다 (attack_root 67건, attack_derived 116건, normal 151건).

1) 신원 필드는 아무것도 가르지 않는다.
   normal 151건은 전부 user_agent=SMF 이고 클라이언트 요청은 모두 src_nf=SMF 다.
   attack_root 67건도 65건이 src_nf=SMF/user_agent=SMF, 나머지 2건이 AMF 다.
   경로도 겹친다 — attack_root 57건이 normal 에도 47건 있는
   GET /nudm-sdm/v2/{imsi}/sm-data 이고 쿼리스트링까지 같은 모양이다.
   즉 값만으로는 구분이 불가능하다.

2) 가르는 것은 "그 조회가 등록 절차에 묶여 있는가" 이다.
   normal 151건의 오퍼레이션은 딱 셋이다 — GET sm-data 47, PUT smf-registrations 50,
   DELETE smf-registrations 54 (PUT/DELETE 의 절반씩은 SCP->UDM 되물음 홉이라
   클라이언트 요청으로는 GET 47 / PUT 25 / DELETE 27 이다).
   정상은 항상 같은 가입자로 GET -> 35ms 뒤 PUT -> 7초 뒤 DELETE 로 돈다.
   attack_root 67건에는 PUT/DELETE 가 단 한 건도 없다. 순수 조회뿐이다.

   "묶였다" = 그 가입자의 등록이 열려 있거나(PUT 후 DELETE 전), 마지막 uecm 쓰기가
   2초 이내다. 이 기준으로 세면
     normal  조회 47건 중 15건이 묶여 있고 32건이 묶여 있지 않다
     attack  조회 67건은 0건이 묶여 있다
   (normal 에도 1.1초 간격 연속 조회 버스트가 한 번 있는데 — imsi-...706 을 7.6초 동안
    6번 — PUT 과 DELETE 사이 구간이라 묶인 것으로 분류된다.)

3) 묶이지 않은 조회는 normal 에도 32건 있으니 그 자체로는 근거가 못 된다.
   대신 '묶이지 않은 조회끼리의 시간 간격'이 완전히 갈린다.
     normal 만 재생 : 간격 31건, 최소 31.94초, 그 다음이 39.17초,
                      이후는 39초대·46초대·78초대에 몰려 있다
                      (정상 가입자 절차가 약 78초 주기로 돌고, 절차 안의 재조회는
                       2)의 기준으로 묶인 것으로 걸러지기 때문이다)
     attack 만 재생 : 간격 66건, 최소 0.29초 / 중앙값 1.19초 / 최대 6.57초
   겹치는 구간이 없다. 같은 가입자끼리로 좁혀도
     normal 최소 39.22초 vs attack 55건 중 29건이 5초 이내다.

   그래서 build 가 정상에서 관측된 최소 간격을 읽어 절반으로 나눠 임계값을 잡는다 —
   이 학습 데이터에서는 가입자 무관 15.97초, 같은 가입자 19.61초가 나온다.
   공격 최대 6.57초와 정상 최소 31.94초 사이에 있고 양쪽에 2배 이상 여유가 있다.

4) 보조 조건 — normal 클라이언트 트래픽에 한 번도 없던 오퍼레이션.
   GET /nudm-sdm/v2/{imsi}/smf-select-data (attack_root 5건)와
   GET /nudm-uecm/v1/{imsi}/registrations/smf-registrations/{n} (attack_root 5건)는
   normal 151건에 0건이다. 다만 smf-select-data 는 원래 정당한 N10 호출이라
   단독으로는 발화시키지 않고, 묶이지 않은 조회가 3배 창(47.9초) 안에 또 있을 때만
   발화한다. 학습 데이터에서는 이 10건이 이미 3)에 전부 걸리므로 추가 탐지는 0건이다.
   느리게 도는 스캔에 대한 보험일 뿐이다.

측정 결과:
  normal 151건만 재생        : 발화 0건
  attack 183건만 재생        : TP=66 FN=1 FP=0  (attack_derived 116건 발화 0건)
  실제 캡처 시각 순 병합 재생 : TP=67 FN=0 FP=1
                               P=0.985 R=1.000 F1=0.993

오탐 1건은 공격 시작 68.7초 뒤에 들어온 정상 세션의 첫 조회다
(GET imsi-...707/sm-data, ts 1788840945630). 직전 묶이지 않은 조회가 3.66초 전
공격 요청이고, 공격자는 8.0초 전에 같은 707 을 조회했다. 이 이벤트는 메서드·경로·
쿼리스트링·src_nf·user_agent 가 공격 요청과 완전히 같고, 정당함을 알려주는 유일한
신호는 38ms "뒤에" 오는 PUT smf-registrations 다. detect 는 앞을 볼 수 없으니
그 시점에는 원리상 구분할 수 없다. 공격 구간과 겹치지 않은 정상 조회 31건은 모두 통과한다.

공격 첫 요청(ts 1788840876904)은 attack 파일만 재생하면 선행 이벤트가 없어 놓친다.
병합 재생에서는 9.92초 전에 정상 절차의 첫 조회가 있어 간격 조건에 걸려 잡힌다 —
즉 이 1건이 잡히는지는 배경 트래픽 위치에 달려 있고, 보장되는 탐지가 아니다.
"""
