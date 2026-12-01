# N7(npcf-smpolicycontrol) 정책 ID 열거(enumeration) 공격을 조회 버스트 구조로 탐지하는 룰
import re

IFACE = "N7"

# /npcf-smpolicycontrol/v1/sm-policies          -> 컬렉션 전체 조회 (id 그룹 None)
# /npcf-smpolicycontrol/v1/sm-policies/{polId}  -> 개별 정책 조회
_SM_POLICY = re.compile(r"^/npcf-smpolicycontrol/v\d+/sm-policies(?:/([^/?]+))?/?$")
# /npcf-smpolicycontrol/v1/sm-policies/{polId}/delete -> 정책 해제
_SM_DELETE = re.compile(r"^/npcf-smpolicycontrol/v\d+/sm-policies/([^/]+)/delete/?$")

BURST_GAP_MS = 60_000       # 이 시간 이상 조회가 끊기면 다른 버스트로 본다
LONG_WINDOW_MS = 600_000    # 버스트를 쪼개며 천천히 훑는 변종용 관측창

# 정상 트래픽이 비어 있을 때 쓰는 하한선 (정상 관측값과 비교해 큰 쪽을 쓴다)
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


def _deleted_ref(event):
    """정책 해제 요청이면 그 정책 id 를, 아니면 None 을 돌려준다."""
    m = _SM_DELETE.match((event.get("path") or "").split("?", 1)[0])
    return m.group(1) if m else None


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

    # 정상에서 '이전 버스트에서 이미 읽은 정책을 삭제 없이 다시 읽는' 일이 있는지 센다.
    prior, deleted, reread = {}, {}, 0
    for b in _bursts(train_normal):
        for ts, ref in b:
            if ref is None:
                continue
            if ref in prior and deleted.get(ref, -1) < prior[ref]:
                reread += 1
        for ts, ref in b:
            if ref is not None:
                prior[ref] = ts
        for e in train_normal:
            d = _deleted_ref(e)
            if d is not None and b[0][0] <= e["ts"] <= b[-1][0]:
                deleted[d] = e["ts"]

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
        "reread_is_normal": reread > 0,
        # 스트리밍 상태
        "b_start": None,     # 현재 버스트 시작 시각
        "b_last": None,      # 마지막 조회 시각
        "b_ids": set(),      # 현재 버스트가 만진 정책 id
        "b_count": 0,        # 현재 버스트의 조회 건수
        "b_flagged": False,  # 현재 버스트가 이미 공격으로 확정됐는지
        "recent": [],        # LONG_WINDOW_MS 동안의 (ts, id)
        "prior_reads": {},   # 지난 버스트에서 읽은 정책 id -> 마지막 조회 시각
        "last_delete": {},   # 정책 id -> 마지막으로 관측된 해제 시각
    }


def detect(event, ctx):
    # 해제는 조회가 아니지만 정책 인스턴스의 수명을 알려준다. 항상 기록해 둔다.
    dref = _deleted_ref(event)
    if dref is not None:
        ctx["last_delete"][dref] = event["ts"]

    ref = _policy_ref(event)
    if ref is False:
        return False

    ts = event["ts"]

    # 버스트 경계: 조회가 BURST_GAP_MS 이상 끊겼으면 새 버스트로 리셋한다.
    # 닫히는 버스트가 읽은 id 는 '지난 버스트에서 읽음'으로 넘긴다.
    if ctx["b_last"] is None or ts - ctx["b_last"] > BURST_GAP_MS:
        for prev in ctx["b_ids"]:
            ctx["prior_reads"][prev] = ctx["b_last"]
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

    # 지난 버스트에서 이미 읽었고, 그 뒤로 해제된 적이 없는 정책을 다시 읽는가?
    # 해제가 없었으면 같은 정책 인스턴스다 — 정상 read-back 은 생성 직후 한 번뿐이므로
    # 같은 인스턴스를 나중에 다시 훑는 것은 재방문 스캔이다.
    stale_reread = (
        not ctx["reread_is_normal"]
        and ref in ctx["prior_reads"]
        and ctx["last_delete"].get(ref, -1) < ctx["prior_reads"][ref]
    )

    ctx["b_ids"].add(ref)

    recent = ctx["recent"]
    recent.append((ts, ref))
    if len(recent) > 64:
        recent[:] = [x for x in recent if ts - x[0] <= LONG_WINDOW_MS]

    hit = (
        ctx["b_flagged"]                                        # 이미 확정된 버스트의 연속
        or stale_reread                                         # 살아 있는 정책의 재방문 조회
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
N7 에서 정상과 공격을 가르는 것은 신원이 아니라 '조회 묶음이 어떤 정책을 몇 개나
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
  - 공격 버스트: 62건 / 99.022초 / 서로 다른 정책 id 14개(1,2,3,4,5,6,8,9,10,11,12 와
    존재하지도 않는 900,901,902), 여기에 컬렉션 목록 조회가 더 붙는다.
폭·건수·길이 세 축 모두 정상 상한과 공격 사이에 겹침이 없다.

build() 는 정상에서 버스트당 서로 다른 id 수(측정 1), 건수(측정 7), 길이(측정 5.484초),
600초 창 안의 서로 다른 id 수(측정 1)를 재고 그 위에 임계값을 잡는다. detect() 는 한
버스트가 정책 id 2개 이상을 만지면(주 조건), 혹은 14건을 넘거나 20초를 넘거나 600초
안에 서로 다른 id 3개 이상이면 공격으로 본다. 컬렉션 목록 조회는 정상에 0건이므로
단독으로 공격이다. 버스트 경계 60초는 15/30/60초 어느 값으로 바꿔도 결과가 같았다.

여기에 '재방문 조회' 조건을 더했다. 두 버스트가 읽은 id 를 대조하면 한 버스트 이상에
걸쳐 읽힌 id 는 4번 단 하나다 — 정상 버스트가 생성 직후 되읽은 바로 그 정책을, 79초
뒤 공격 버스트가 맨 처음 두 건으로 다시 읽는다. 그 사이 4번의 해제(POST
/sm-policies/4/delete)는 한 번도 관측되지 않는다. 캡처 전체에서 4번 해제는 74,077초
지점의 단 한 번뿐이므로, 두 조회는 같은 정책 인스턴스를 가리킨다. 정상 read-back 은
생성 직후 한 묶음으로 끝나고 다시 돌아오지 않으므로, 해제된 적 없는 정책을 나중 버스트
에서 다시 읽는 것은 재방문 스캔이다. 해제 여부를 따지는 이유는 정책 id 가 재사용되기
때문이다(해제 경로에 1,7,8,9,10,12,13,14,15 등이 2~4회씩 반복 등장한다). 해제 뒤 다시
생성된 id 를 읽는 것은 다른 인스턴스의 정상 read-back 이므로 발화하지 않는다. 정상
301건에서 이 조건에 걸리는 조회는 0건이라 build() 가 직접 세어 확인하고, 0이 아니면
조건 자체를 끈다.

'최근 생성이 없는 GET' 규칙은 검증해보고 버렸다. 정상 read-back 은 생성 1.728초 뒤,
공격 첫 조회는 생성 2.141초 뒤로 생성 근접성이 겹친다. 갈리지 않는다. 애초에 정상
생성 154건 중 되읽기가 뒤따르는 것은 1건뿐이라 생성은 조회의 면허가 아니다.

훈련 데이터 전체(정상 301건 + 공격 190건)를 시각 순으로 합쳐 흘려보낸 결과:
attack_root 56건 전부 탐지, 정상 301건 중 오탐 0건 — 정밀도 1.000, 재현율 1.000,
F1 1.000.
""".strip()
