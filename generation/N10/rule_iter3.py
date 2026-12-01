# N10 가입자 데이터 수집(SDM 스캔) 탐지 규칙 — 등록 절차에 묶이지 않은 조회의 밀도·확산으로 판별한다

import re
from collections import deque

IFACE = "N10"

_IMSI_RE = re.compile(r"imsi-\d+")
_NUM_RE = re.compile(r"/\d+(?=/|$)")

# uecm 쓰기 직후의 재조회는 같은 절차의 일부로 본다
GRACE_MS = 2_000
# 밀도·확산을 재는 창
WINDOW_MS = 30_000
# 정상에서 관측된 최소 간격의 절반을 임계값으로 쓴다
SAFETY = 2.0
MIN_GAP_MS = 1_000
MAX_GAP_MS = 16_000
# 창 안 임계값의 하한 — 정상에서 관측된 최대치보다 최소 이만큼은 커야 발화한다
MIN_BURST = 3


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
        self.open_reg = set()   # 등록이 열려 있는 가입자
        self.last_write = {}    # 가입자별 마지막 uecm 쓰기 시각
        self.window = deque()   # 최근 WINDOW_MS 안의 (시각, 가입자)
        self.last_loose = None  # 마지막 '묶이지 않은 조회' 시각

    def observe_write(self, event, imsi, ts):
        if event.get("method") == "PUT":
            self.open_reg.add(imsi)
        else:
            self.open_reg.discard(imsi)
        self.last_write[imsi] = ts

    def backed(self, imsi, ts):
        """이 조회가 그 가입자의 등록 절차에 묶여 있는가."""
        if imsi in self.open_reg:
            return True
        last = self.last_write.get(imsi)
        return last is not None and ts - last <= GRACE_MS

    def note_loose(self, imsi, ts):
        """묶이지 않은 조회를 창에 넣고 (직전과의 간격, 창 안 건수, 창 안 가입자 수)를 준다."""
        gap = None if self.last_loose is None else ts - self.last_loose
        self.last_loose = ts
        self.window.append((ts, imsi))
        while self.window and ts - self.window[0][0] > WINDOW_MS:
            self.window.popleft()
        return gap, len(self.window), len({s for _, s in self.window})


def _profile(events):
    """정상 트래픽을 재생해 '묶이지 않은 조회'의 간격·밀도·확산을 측정한다."""
    state = _State()
    min_gap = None
    max_count = 0
    max_spread = 0

    for event in sorted(events, key=lambda e: e.get("ts") or 0):
        if not _is_client(event):
            continue
        ts = event.get("ts")
        if ts is None:
            continue
        imsi = _imsi(event.get("path"))
        if _is_reg_write(event):
            state.observe_write(event, imsi, ts)
            continue
        if not _is_read(event) or imsi is None:
            continue
        if state.backed(imsi, ts):
            continue
        gap, count, spread = state.note_loose(imsi, ts)
        if gap is not None and (min_gap is None or gap < min_gap):
            min_gap = gap
        max_count = max(max_count, count)
        max_spread = max(max_spread, spread)

    return min_gap, max_count, max_spread


def build(train_normal):
    """정상 트래픽에서 (1) 정상 오퍼레이션 집합과 (2) 묶이지 않은 조회의 간격·밀도 상한을 뽑는다."""
    min_gap, max_count, max_spread = _profile(train_normal)

    gap_ms = MAX_GAP_MS if min_gap is None else min_gap / SAFETY
    gap_ms = max(MIN_GAP_MS, min(MAX_GAP_MS, int(gap_ms)))

    clients = [e for e in train_normal if _is_client(e)]
    return {
        "known_ops": {_op(e) for e in clients},
        # 정상 클라이언트가 실제로 말을 거는 상대 (이 배치에서는 SCP 하나뿐이다)
        "known_dst": {e.get("dst_nf") for e in clients},
        "gap": gap_ms,
        "count": max(MIN_BURST, max_count + 1),
        "spread": max(MIN_BURST, max_spread + 1),
        "state": _State(),
    }


def _odd_shape(event, ctx):
    """정상 트래픽이 한 번도 만들지 않는 모양의 조회인가."""
    # SCP 를 건너뛰고 UDM 을 직접 찌른 요청 — 이 배치는 모든 SBI 가 프록시를 지난다
    if event.get("dst_nf") not in ctx["known_dst"]:
        return True
    # 정상 SMF 가 쓰지 않는 오퍼레이션 (smf-select-data 조회, 자기 등록의 되읽기)
    if _op(event) not in ctx["known_ops"]:
        return True
    # dnn·snssai 로 범위를 좁히지 않은 sm-data 조회는 세션 설정이 아니라 수집이다
    path = event.get("path") or ""
    if path.split("?")[0].endswith("/sm-data") and "dnn=" not in path:
        return True
    return False


def detect(event, ctx):
    # iface 라벨 대신 오퍼레이션으로 거른다 — 같은 UDM 조회가 N8 로 찍혀 오기도 한다
    if not _is_client(event):
        return False

    state = ctx["state"]
    ts = event.get("ts")
    if ts is None:
        return False
    imsi = _imsi(event.get("path"))

    if _is_reg_write(event):
        state.observe_write(event, imsi, ts)
        return False

    if not _is_read(event) or imsi is None:
        return False

    # 이 가입자에게 진행 중인(또는 방금 끝난) 등록 절차가 있으면 정당한 조회다
    if state.backed(imsi, ts):
        return False

    gap, count, spread = state.note_loose(imsi, ts)

    # 절차에 묶이지 않은 조회가 정상보다 촘촘하거나, 여러 가입자로 번지면 스캔이다
    if gap is not None and gap <= ctx["gap"]:
        return True
    if count >= ctx["count"] or spread >= ctx["spread"]:
        return True
    # 느리게 도는 스캔은 밀도로는 안 잡힌다 — 정상에 없던 모양이면 단독으로도 본다
    return _odd_shape(event, ctx)


EVIDENCE = """
학습 데이터에서 실제로 센 값들이다 (attack_root 67건, attack_derived 116건, normal 151건).

1) 신원 필드는 아무것도 가르지 않는다.
   normal 151건은 전부 user_agent=SMF 이고 클라이언트 요청은 모두 src_nf=SMF·dst_nf=SCP 다.
   attack_root 67건도 64건이 src_nf=SMF/user_agent=SMF 다.
   경로도 겹친다 — attack_root 54건이 normal 에 47건 있는 GET /nudm-sdm/v2/{imsi}/sm-data 이고
   쿼리스트링(single-nssai=…&dnn=5g.internet)까지 글자 단위로 같다.
   값만 보면 구분이 불가능하다.

2) 가르는 것은 "그 조회가 등록 절차에 묶여 있는가" 이다.
   normal 의 오퍼레이션은 딱 셋 — GET sm-data 47, PUT smf-registrations 50,
   DELETE smf-registrations 54 (PUT/DELETE 는 절반이 SCP->UDM 되물음 홉이라
   클라이언트 요청만 세면 GET 47 / PUT 25 / DELETE 27 이다).
   정상은 언제나 같은 가입자로 GET -> 35ms 뒤 PUT -> 7초 뒤 DELETE 로 돈다.
   attack_root 67건에는 PUT/DELETE 가 한 건도 없다. 순수 조회뿐이다.

   "묶였다" = 그 가입자의 등록이 열려 있거나(PUT 후 DELETE 전) 마지막 uecm 쓰기가 2초 이내다.
   이 기준으로 세면  normal 조회 47건 중 15건이 묶여 있고 32건이 묶여 있지 않다.
   attack_root 67건은 0건이 묶여 있다.
   (normal 에도 1.1초 간격 연속 조회 버스트가 한 번 있다 — imsi-…706 을 7.6초 동안 6번 —
    이건 PUT 과 DELETE 사이 구간이라 묶인 것으로 걸러진다.)

3) 묶이지 않은 조회는 normal 에도 32건 있으니 그것만으로는 근거가 못 된다.
   그 32건의 '밀도'와 '확산'을 재면 완전히 갈린다.
     normal 만 재생 : 연속 간격 최소 31.94초(다음이 39.17초),
                      30초 창 안 조회 최대 1건 / 가입자 최대 1명
     attack 만 재생 : 연속 간격 최소 0.29초·중앙값 1.19초,
                      30초 창 안 조회 최대 30건 / 가입자 최대 11명
   그래서 build 가 정상에서 잰 값으로 임계를 잡는다 — 간격 15.97초(최소값의 절반),
   창 안 건수 3건, 창 안 가입자 3명 (둘 다 정상 최대치 +1 과 하한 3 중 큰 값).
   공격은 창 안 건수가 3건 이상인 구간이 66/67, 가입자 3명 이상이 55/67 이다.

4) 보조 조건 — 정상이 한 번도 만들지 않는 모양. 느린 스캔에 대비한 것으로,
   이 학습 데이터에서는 셋 다 3)의 밀도 조건에도 걸린다.
     GET /nudm-sdm/v2/{imsi}/smf-select-data          attack_root 5건 / normal 0건
     GET /nudm-uecm/v1/{imsi}/registrations/smf-…/{n} attack_root 5건 / normal 0건
     dnn 없는 sm-data 조회                            attack_root 5건 / normal 0건 (정상 47건은 전부 dnn+snssai 로 범위를 좁힌다)
     dst_nf 가 SCP 가 아닌 요청(UDM 직타)             attack_root 1건 / normal 0건

5) 정상·공격을 실제 수집 순서대로 합쳐 돌린 결과 — TP 67 / FP 1 / FN 0 (P 0.985, R 1.000, F1 0.993).
   유일한 FP 는 스캔이 한창일 때 도착한 진짜 등록 시작 조회다 (imsi-…707, 스캔의 같은
   가입자 조회로부터 8.0초 뒤). 그 순간에 보이는 필드로는 공격 조회와 글자 하나 다르지 않고,
   정당함을 증명하는 PUT 은 35ms '뒤'에 온다 — 스트리밍 판정으로는 피할 수 없는 한 건이다.
   이 한 건을 없애려면 간격 임계를 3.6초 밑으로 내려야 하고 그러면 공격 6건을 놓쳐(F1 0.953) 손해다.
"""
