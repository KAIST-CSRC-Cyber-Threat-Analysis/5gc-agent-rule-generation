# BSF 바인딩 열람(Nbsf) 이상 탐지 규칙 — 정상에 없는 읽기 형태와 조회 키 스윕(폭)을 잡는다

from collections import deque

IFACE = "Nbsf"

# 조회 키 폭(distinct lookup key) 을 세는 슬라이딩 윈도우 길이(ms)
WINDOW_MS = 60_000

# 정상이 보인 폭 위에 얹는 여유. 정상 버스트 두 개가 겹쳐도 오탐하지 않게 한다.
BREADTH_MARGIN = 2
BREADTH_FLOOR = 3


def _read_form(event):
    """읽기 요청의 형태를 (리소스, 필터 유무) 로 축약한다. 가입자 식별자·id 값은 버린다."""
    path = event.get("path") or ""
    base, _, query = path.partition("?")
    segs = [s for s in base.split("/") if s]
    if not segs:
        return None
    if query:
        return ("/".join(segs), "search")        # /pcfBindings?ipv4Addr=...
    if segs[-1].isdigit():
        return ("/".join(segs[:-1]), "item")     # /pcfBindings/{bindingId}
    return ("/".join(segs), "collection")        # /pcfBindings


def _lookup_key(event):
    """읽기 요청이 겨냥한 바인딩. 값 자체는 기억하지 않고 폭을 세는 데만 쓴다."""
    path = event.get("path") or ""
    base, _, query = path.partition("?")
    if query:
        # 파라미터 순서가 달라도 같은 조회로 세도록 정렬한다.
        return "q:" + "&".join(sorted(p for p in query.split("&") if p))
    segs = [s for s in base.split("/") if s]
    if segs and segs[-1].isdigit():
        return "id:" + segs[-1]
    return "all:" + base


def build(train_normal):
    """정상 트래픽에서 (1) 허용 읽기 형태, (2) 한 윈도우 안에서 관측된 조회 키 폭의 상한을 뽑는다."""
    read_forms = set()
    reads = []
    for e in train_normal:
        if e.get("iface") != IFACE or e.get("src_nf") == "SCP":
            continue
        if e.get("method") != "GET":
            continue
        form = _read_form(e)
        if form:
            read_forms.add(form)
        reads.append((e.get("ts") or 0, _lookup_key(e)))

    # 정상 읽기가 한 윈도우 안에서 건드린 서로 다른 바인딩 키의 최대 개수 (투 포인터)
    reads.sort()
    max_breadth = 0
    counts, lo = {}, 0
    for hi, (ts_hi, key) in enumerate(reads):
        counts[key] = counts.get(key, 0) + 1
        while reads[lo][0] < ts_hi - WINDOW_MS:
            k = reads[lo][1]
            counts[k] -= 1
            if not counts[k]:
                del counts[k]
            lo += 1
        if len(counts) > max_breadth:
            max_breadth = len(counts)

    return {
        "read_forms": read_forms,
        "breadth_threshold": max(BREADTH_FLOOR, max_breadth + BREADTH_MARGIN),
        "window": deque(),                      # [(ts, key)] — detect 가 유지하는 상태
        "live": {},                             # key -> 윈도우 안 잔여 개수
    }


def detect(event, ctx):
    if event.get("iface") != IFACE:
        return False

    # 프록시가 되물은 홉(SCP 발신)은 원 요청의 복사본이다. 원 요청만 본다.
    if event.get("src_nf") == "SCP":
        return False

    # 쓰기(POST/DELETE/PATCH)는 바인딩 생애주기 그 자체다. 열람 공격만 본다.
    if event.get("method") != "GET":
        return False

    # (1) 정상 프로파일에 없는 읽기 형태 — 바인딩 단건 읽기·컬렉션 통째 읽기
    form = _read_form(event)
    hit = form is not None and form not in ctx["read_forms"]

    # (2) 조회 키 스윕 — 최근 윈도우 안에서 서로 다른 바인딩을 정상보다 넓게 훑는가
    ts = event.get("ts") or 0
    win, live = ctx["window"], ctx["live"]
    key = _lookup_key(event)
    win.append((ts, key))
    live[key] = live.get(key, 0) + 1
    cutoff = ts - WINDOW_MS
    while win and win[0][0] < cutoff:
        old = win.popleft()[1]
        live[old] -= 1
        if not live[old]:
            del live[old]
    if len(live) >= ctx["breadth_threshold"]:
        hit = True

    return hit


EVIDENCE = """
Nbsf(BSF 바인딩 관리) 정상 트래픽은 PCF 의 바인딩 생애주기 그 자체다. 정상 301건은
POST /pcfBindings 154건, DELETE /pcfBindings/{id} 140건, GET /pcfBindings?ipv4Addr= 7건
뿐이다. 공격 root 63건은 전부 GET 이다(검색 53, id 단건 6, 컬렉션 통째 4).

신원 필드는 아무것도 가르지 못한다. root 63건 중 61건이 src_nf=PCF, user_agent=PCF 로
정상 301건과 완전히 같고 나머지 2건만 AMF 를 자칭한다. 그래서 신원은 읽지 않는다.
"GET 이면 공격" 도 함정이다. 정상 GET 7건은 공격 버스트가 시작되기 1.2초 전에 끝나는
같은 성격의 조회 버스트라서, 그렇게 쓰면 정상 7건을 그대로 오탐한다(F1 0.947).

실제로 가르는 것은 두 가지이고, 둘 다 build 가 정상 트래픽에서 뽑아낸다.

(1) 읽기 형태. 정상 GET 7건은 전부 ?ipv4Addr= 필터 검색이다. 필터 없는 읽기 —
    GET /pcfBindings/{id} 와 GET /pcfBindings — 는 정상 301건에 0건, 공격 root 에 각각
    6건과 4건 있다. 정상에서 뽑은 읽기 형태 집합 {(pcfBindings, search)} 에 없으면
    발사한다. root 10건 탐지, 정상 오탐 0건.

(2) 조회 폭. 정상 GET 7건이 물어본 주소는 10.45.0.31 하나뿐이다. 74,536초 전체에서
    한 윈도우당 서로 다른 조회 키가 1개라는 뜻이다. 공격은 113초 동안 서로 다른 14개
    주소와 3개 바인딩 id 를 훑는다. build 가 정상에서 측정한 최대 폭 1 에 여유 2를
    더해 임계값 3을 잡고, detect 는 최근 60초 안의 서로 다른 조회 키가 3개 이상이면
    발사한다.

시간순 병합 스트림에서 root 62/63 탐지, 정상 301건 중 오탐 0건
(정밀도 1.000, 재현율 0.984, F1 0.992). 놓치는 1건은 스윕의 첫 요청으로, 그 시점에는
아직 폭이 1이라 어떤 폭 기반 규칙으로도 잡을 수 없다. Nbsf attack_derived 미러 홉
21건에도 한 번 발사하지 않는다(측정값 0건).

임계값을 2(정상 최대 폭 +1)로 낮추면 학습 데이터에서는 63/63 F1 1.000 이 나오지만,
그건 정상 조회 버스트가 이 파일에 딱 하나뿐이라서 공짜로 보이는 것이다. 정상 버스트를
하나 더(다른 주소) 복제해 넣어 보면 임계값 2는 두 버스트 간격 1초/3초/7초/20초/40초
모두에서 오탐 6~11건을 낸다(F1 0.93~0.96). 임계값 3은 같은 실험에서 어느 간격에서도
오탐 0건이고, 버스트 세 개가 60초 안에 겹쳐야 비로소 오탐이 생긴다. 학습 데이터에서
확실한 0.008 을 내주고, 서로 다른 가입자 두 명을 동시에 조회하는 평범한 정상 패턴에서
0.07 을 잃을 위험을 없앤 것이다.

윈도우 60초는 학습 데이터 안에서는 45초·90초와 결과가 같다(모두 62/63, 오탐 0).
공격 root 의 최대 간격이 6.4초라 더 짧아도 되지만, 임계값이 3이라 윈도우를 넓혀도
오탐이 늘지 않으므로 더 느린 스윕까지 견디게 넓은 쪽을 택했다.

특정 주소, 가입자 id, 포트, 시각은 기억하지 않는다. 기억하는 것은 정상에 존재하는
읽기 형태 1개와 한 윈도우가 허용하는 조회 키 개수 1개뿐이다. 쿼리 파라미터는 정렬해서
비교하므로 순서가 달라도 같은 조회로 센다.

공격 파일만 단독으로 흘리면 60/63 이다. 병합 스트림보다 2건 더 놓치는데, 바로 앞
정상 버스트의 조회 키가 윈도우에 없어 폭이 늦게 차기 때문이다.

비용은 build 0.04ms, detect 0.18us/이벤트로 측정했다. 윈도우는 키별 잔여 개수를
증분으로 관리해서 이벤트당 상수 시간이다.
"""
