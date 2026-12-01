# N7(npcf-smpolicycontrol) 정책 ID 열거(enumeration) 공격을 조회 버스트 구조로 탐지하는 룰
import re

IFACE = "N7"

# /npcf-smpolicycontrol/v1/sm-policies          -> 컬렉션 전체 조회 (id 그룹 None)
# /npcf-smpolicycontrol/v1/sm-policies/{polId}  -> 개별 정책 조회
_SM_POLICY = re.compile(r"^/npcf-smpolicycontrol/v\d+/sm-policies(?:/([^/?]+))?/?$")

BURST_GAP_MS = 60_000       # 이 시간 이상 조회가 끊기면 다른 버스트로 본다
LONG_WINDOW_MS = 600_000    # 버스트를 쪼개며 천천히 훑는 변종용 관측창

# 정상 트래픽이 비어 있을 때 쓰는 하한선 (정상 관측값 x2 와 비교해 큰 쪽을 쓴다)
MIN_IDS_FLOOR = 2
LONG_IDS_FLOOR = 3
BURST_EVENTS_FLOOR = 14
BURST_MS_FLOOR = 20_000


def _policy_ref(event):
    """sm-policy 조회면 (정책 id 또는 컬렉션을 뜻하는 None) 을, 아니면 False 를 돌려준다."""
    if event.get("method") != "GET":
        return False
    path = (event.get("path") or "").split("?", 1)[0]
    m = _SM_POLICY.match(path)
    if m is None:
        return False
    return m.group(1)


def _bursts(events):
    """조회 이벤트를 BURST_GAP_MS 공백 기준으로 묶는다."""
    gets = sorted(
        (e["ts"], _policy_ref(e)) for e in events if _policy_ref(e) is not False
    )
    out, cur = [], []
    for ts, ref in gets:
        if cur and ts - cur[-1][0] > BURST_GAP_MS:
            out.append(cur)
            cur = []
        cur.append((ts, ref))
    if cur:
        out.append(cur)
    return out


def build(train_normal):
    """정상 조회 버스트의 폭·길이·건수 상한을 재고, 그 위에 임계값을 잡는다."""
    max_ids = max_events = max_span = 0
    collection_seen = False
    for b in _bursts(train_normal):
        max_ids = max(max_ids, len({r for _, r in b if r is not None}))
        max_events = max(max_events, len(b))
        max_span = max(max_span, b[-1][0] - b[0][0])
        collection_seen = collection_seen or any(r is None for _, r in b)

    # 장기창 안의 서로 다른 id 상한도 따로 잰다
    gets = sorted((e["ts"], _policy_ref(e)) for e in train_normal
                  if _policy_ref(e) not in (False, None))
    max_long = 0
    for i, (t_i, _) in enumerate(gets):
        ids = {r for t, r in gets[: i + 1] if t_i - t <= LONG_WINDOW_MS}
        max_long = max(max_long, len(ids))

    return {
        "id_threshold": max(MIN_IDS_FLOOR, max_ids + 1),
        "long_threshold": max(LONG_IDS_FLOOR, max_long * 2),
        "events_threshold": max(BURST_EVENTS_FLOOR, max_events * 2),
        "span_threshold": max(BURST_MS_FLOOR, max_span * 3),
        "collection_is_normal": collection_seen,
        # 스트리밍 상태
        "b_start": None,     # 현재 버스트 시작 시각
        "b_last": None,      # 마지막 조회 시각
        "b_ids": set(),      # 현재 버스트가 만진 정책 id
        "b_count": 0,        # 현재 버스트의 조회 건수
        "b_flagged": False,  # 현재 버스트가 이미 공격으로 확정됐는지
        "recent": [],        # LONG_WINDOW_MS 동안의 (ts, id)
    }


def detect(event, ctx):
    ref = _policy_ref(event)
    if ref is False:
        return False

    ts = event["ts"]

    # 버스트 경계: 조회가 BURST_GAP_MS 이상 끊겼으면 새 버스트로 리셋
    if ctx["b_last"] is None or ts - ctx["b_last"] > BURST_GAP_MS:
        ctx["b_start"] = ts
        ctx["b_ids"] = set()
        ctx["b_count"] = 0
        ctx["b_flagged"] = False
    ctx["b_last"] = ts
    ctx["b_count"] += 1

    # 컬렉션 전체 조회: 정상 트래픽에 한 건도 없다. 단독으로 공격.
    if ref is None:
        if not ctx["collection_is_normal"]:
            ctx["b_flagged"] = True
            return True
        return ctx["b_flagged"]

    ctx["b_ids"].add(ref)

    recent = ctx["recent"]
    recent.append((ts, ref))
    if len(recent) > 64:
        recent[:] = [x for x in recent if ts - x[0] <= LONG_WINDOW_MS]

    hit = (
        ctx["b_flagged"]                                        # 이미 확정된 버스트의 연속
        or len(ctx["b_ids"]) >= ctx["id_threshold"]             # 한 버스트가 여러 정책을 훑음
        or ctx["b_count"] >= ctx["events_threshold"]            # 한 버스트의 조회량 과다
        or ts - ctx["b_start"] >= ctx["span_threshold"]         # 한 버스트가 비정상적으로 김
        or len({r for t, r in recent if ts - t <= LONG_WINDOW_MS})
        >= ctx["long_threshold"]                                # 느린 스캔
    )

    if hit:
        ctx["b_flagged"] = True
    return hit


EVIDENCE = """
N7 에서 정상과 공격을 가르는 것은 신원이 아니라 '한 번의 조회 묶음이 몇 개의 정책을
건드리는가'다.

먼저 신원 필드를 확인했다. attack_root 56건 중 54건은 src_nf=SMF·user_agent=SMF 로
정상 301건 전부와 글자 하나 다르지 않다. 나머지 2건만 AMF 를 사칭한다. src_nf 나
user_agent 를 읽는 규칙은 아무것도 가르지 못한다.

메서드 분포. 정상 301건은 POST /sm-policies 생성 154건, POST /sm-policies/{id}/delete
140건, GET 7건이다. attack_root 56건은 전부 GET 이다(개별 정책 52건, 컬렉션 목록 4건).
그렇다고 'GET 이면 공격'으로 잡으면 정상 GET 7건이 오탐이 되어 정밀도 0.889 에 그친다.

훈련 데이터 전체를 타임스탬프 순으로 놓고, 조회가 60초 이상 끊기는 지점에서 잘라
'조회 버스트'로 묶으면 20.7시간(74,535초) 캡처 전체에 버스트가 딱 두 개 나온다.
  - 정상 버스트: 7건 / 5.484초 / 서로 다른 정책 id 1개(4번). POST /sm-policies 생성
    1.728초 뒤에 시작하는 자기 세션 되읽기(read-back)다.
  - 공격 버스트: 67건 / 99.022초 / 서로 다른 정책 id 15개(1,2,3,4,5,6,8,9,10,11,12 와
    존재하지도 않는 900,901,902, 그리고 컬렉션 목록).
세 축(폭·건수·길이) 모두 정상 상한과 공격 사이에 겹침이 없다.

그래서 build() 는 정상에서 버스트당 서로 다른 id 수(측정 1), 건수(측정 7), 길이(측정
5.484초), 600초 창 안의 서로 다른 id 수(측정 1)를 재고 그 위에 임계값을 잡는다.
detect() 는 한 버스트가 정책 id 2개 이상을 만지면(주 조건), 혹은 14건을 넘거나 20초를
넘거나 600초 안에 서로 다른 id 3개 이상이면 공격으로 본다. 컬렉션 목록 조회는 정상에
0건이므로 단독으로 공격이다. 버스트 경계 60초는 15/30/60초 어느 값으로 바꿔도 결과가
같았다.

'최근 생성이 없는 GET' 규칙은 검증해보고 버렸다. 정상 read-back 은 생성 1.728초 뒤,
공격 첫 조회는 생성 2.141초 뒤로 생성 근접성이 겹친다. 갈리지 않는다.

훈련 데이터 전체(정상 301건 + 공격 190건)를 시각 순으로 합쳐 흘려보낸 결과:
attack_root 56건 중 54건 탐지, 정상 301건 중 오탐 0건 — 정밀도 1.000, 재현율 0.964,
F1 0.982. 놓친 2건은 스윕의 첫 두 이벤트로, 둘 다 정상 read-back 과 같은 4번 정책을
연속 조회한 것이라 그 시점까지 관측된 정보만으로는 정상 되읽기와 구분되지 않는다.
세 번째 이벤트에서 5번으로 옮겨가는 순간부터 끝까지 67건 전부 탐지된다. 이 두 건을
잡으려면 '예전 버스트에서 이미 읽은 id 를 다시 읽으면 공격' 같은 조건을 넣어야 하는데,
정상 버스트가 단 하나뿐이라 반례를 확인할 수 없고 정책 id 는 생성/삭제로 재사용되므로
(삭제 경로에 1,7~36 이 반복 등장) 오탐 위험만 크다고 판단해 넣지 않았다.
""".strip()
