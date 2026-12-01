# BSF 바인딩 열람(Nbsf) 이상 탐지 규칙 — 정상에 없는 읽기 형태, 조회 키 스윕(폭), 프록시 우회를 잡는다

from collections import deque

IFACE = "Nbsf"

# 조회 키 폭(distinct lookup key) 을 세는 슬라이딩 윈도우 길이(ms)
WINDOW_MS = 60_000

# 정상이 보인 폭 위에 얹는 여유. 정상 조회 버스트 두 개가 겹쳐도 오탐하지 않게 한다.
BREADTH_MARGIN = 2
BREADTH_FLOOR = 3


def _split(path):
    """경로를 (기본 경로 세그먼트, 쿼리) 로 쪼갠다."""
    base, _, query = (path or "").partition("?")
    return [s for s in base.split("/") if s], query


def _shape(event, collections):
    """읽기 요청을 (컬렉션, 형태) 로 축약한다. 가입자 식별자·바인딩 id 값은 버린다.

    바인딩 id 가 숫자인지 UUID 인지는 가정하지 않는다. 정상 트래픽에서 배운 컬렉션
    경로의 자식이면 단건 읽기로 본다.
    """
    segs, query = _split(event.get("path"))
    if not segs:
        return None
    base = "/".join(segs)
    if query:
        # 파라미터 순서가 달라도 같은 조회로 세도록 정렬한다.
        return (base, "search", "&".join(sorted(p for p in query.split("&") if p)))
    if base in collections:
        return (base, "collection", "")
    parent = "/".join(segs[:-1])
    if parent in collections:
        return (parent, "item", segs[-1])
    return (base, "other", "")


def _is_client_hop(event):
    """프록시가 되물은 홉이 아니라 원 요청인가."""
    return event.get("src_nf") != "SCP"


def build(train_normal):
    """정상 트래픽에서 컬렉션 경로, 허용 읽기 형태, 한 윈도우가 허용하는 조회 폭을 뽑는다."""
    normal = [e for e in train_normal if e.get("iface") == IFACE]

    # (a) 컬렉션 경로 — POST 대상 경로와, 단건 DELETE 의 부모 경로.
    collections = set()
    for e in normal:
        segs, query = _split(e.get("path"))
        if query or not segs:
            continue
        if e.get("method") == "POST":
            collections.add("/".join(segs))
        elif e.get("method") == "DELETE" and len(segs) > 1:
            collections.add("/".join(segs[:-1]))

    # (b) 정상 읽기가 취한 형태와, 그 읽기가 겨냥한 조회 키
    read_forms = set()
    reads = []
    for e in normal:
        if not _is_client_hop(e) or e.get("method") != "GET":
            continue
        shape = _shape(e, collections)
        if shape is None:
            continue
        read_forms.add(shape[:2])
        reads.append((e.get("ts") or 0, shape))

    # (c) 정상 읽기가 한 윈도우 안에서 건드린 서로 다른 조회 키의 최대 개수 (투 포인터)
    reads.sort(key=lambda r: r[0])
    max_breadth = 0
    counts, lo = {}, 0
    for hi in range(len(reads)):
        ts_hi, key = reads[hi]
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
        "collections": collections,
        "read_forms": read_forms,
        "breadth_threshold": max(BREADTH_FLOOR, max_breadth + BREADTH_MARGIN),
        "window": deque(),                      # [(ts, key)] — detect 가 유지하는 상태
        "live": {},                             # key -> 윈도우 안 잔여 개수
    }


def detect(event, ctx):
    if event.get("iface") != IFACE:
        return False

    # 프록시가 되물은 홉(SCP 발신)은 원 요청의 복사본이다. 원 요청만 본다.
    if not _is_client_hop(event):
        return False

    # (1) 프록시 우회 — 원 요청인데 수신이 SCP 가 아니면 SBI 경로를 건너뛴 것이다.
    if event.get("dst_nf") != "SCP":
        return True

    # 쓰기(POST/DELETE/PATCH)는 바인딩 생애주기 그 자체다. 열람 공격만 본다.
    if event.get("method") != "GET":
        return False

    shape = _shape(event, ctx["collections"])
    if shape is None:
        return False

    # (2) 정상 프로파일에 없는 읽기 형태 — 바인딩 단건 읽기·컬렉션 통째 읽기
    hit = shape[:2] not in ctx["read_forms"]

    # (3) 조회 키 스윕 — 최근 윈도우 안에서 서로 다른 바인딩을 정상보다 넓게 훑는가
    ts = event.get("ts") or 0
    win, live = ctx["window"], ctx["live"]
    win.append((ts, shape))
    live[shape] = live.get(shape, 0) + 1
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
뿐이다(절반은 SCP→BSF 미러 홉이라 원 요청은 153건). 공격 root 63건은 전부 GET 이다
— 필터 검색 53, 단건 id 6, 컬렉션 통째 4.

신원 필드는 아무것도 가르지 못한다. root 63건 중 61건이 src_nf=PCF, user_agent=PCF 로
정상과 완전히 같고 나머지 2건만 AMF 를 자칭한다. 그래서 신원은 읽지 않는다.
"GET 이면 공격" 도 함정이다. 정상 GET 7건은 공격 버스트가 시작되기 1.2초 전에 끝나는
같은 성격의 조회 버스트라서, 그렇게 쓰면 정상 7건을 그대로 오탐한다(F1 0.947).

바인딩 상태로 가르려는 시도는 데이터가 받쳐 주지 않아서 버렸다. POST 본문에 ipv4Addr
이 들어 있어 "조회 대상에 살아 있는 바인딩이 있는가" 를 보려 했지만, 공격이 조회한
주소 14개는 전부 정상 POST 에 등장한 주소였고(미등장 0개), 마지막 POST 이후 경과
시간도 정상 4,779초 대 공격 4,794초로 겹친다. 바인딩 id 로 표를 복원하는 것도
불가능하다 — 정상 DELETE 70건 중 36건이 캡처 시작 전에 만들어진 id 를 지운다.

실제로 가르는 것은 세 가지이고, 모두 build 가 정상 트래픽에서 뽑아낸다.

(1) 프록시 우회. 정상 원 요청 153건은 예외 없이 dst_nf=SCP 다. 수신이 SCP 가 아닌
    원 요청은 정상 301건에 0건, 공격 root 에 1건(PCF→BSF 직접 호출) 있다.

(2) 읽기 형태. 정상 GET 7건은 전부 ?ipv4Addr= 필터 검색이다. 필터 없는 읽기 —
    단건 읽기와 컬렉션 통째 읽기 — 는 정상 301건에 0건, 공격 root 에 각각 6건과 4건
    있다. 단건/컬렉션 구분은 id 가 숫자라는 가정 없이, 정상에서 배운 컬렉션 경로
    (POST 대상과 DELETE 부모, 여기서는 nbsf-management/v1/pcfBindings 하나)의
    자식인지로 판정한다.

(3) 조회 폭. 정상 GET 7건이 물어본 주소는 10.45.0.31 하나뿐이다. 74,536초 전체에서
    한 윈도우당 서로 다른 조회 키가 1개라는 뜻이다. 공격은 113초 동안 서로 다른 14개
    주소와 3개 바인딩 id 를 훑는다. build 가 정상에서 측정한 최대 폭 1 에 여유 2를
    더해 임계값 3을 잡고, detect 는 최근 60초 안의 서로 다른 조회 키가 3개 이상이면
    발사한다.

시간순 병합 스트림에서 root 62/63 탐지, 정상 301건 중 오탐 0건
(정밀도 1.000, 재현율 0.984, F1 0.992). Nbsf attack_derived 미러 홉 29건에도 한 번도
발사하지 않는다.

놓치는 1건은 스윕의 첫 요청(?ipv4Addr=10.45.0.30)이다. 이 이벤트는 정상 조회와
경로 형태·신원·메서드가 전부 같고, 오직 주소 값만 다르다. 그 시점의 조회 폭은 1이라
어떤 폭 기반 규칙으로도 잡을 수 없다.

임계값을 2로 낮추면 병합 스트림에서 63/63 F1 1.000 이 나오지만, 그건 진짜 신호가
아니라 배치의 우연이다. 확인해 봤다 — 공격 파일만 단독으로 흘리면 임계값 2도
윈도우 10초·20초·60초 모두에서 똑같이 62/63 으로 그 첫 요청을 놓친다. 병합
스트림에서만 잡히는 이유는 1.2초 전에 끝난 정상 .31 버스트가 두 번째 키를 공짜로
채워 주기 때문이다. 즉 임계값 2가 버는 1건은 "공격이 정상 조회 직후에 시작했다" 는
이번 캡처의 우연에 얹혀 있고, 평가 데이터에서 그 인접성이 없으면 그대로 사라진다.

반면 임계값 2가 지는 위험은 구조적이다. 정상 조회 버스트를 다른 주소로 하나 복제해
넣어 보면, 임계값 2는 두 버스트 간격 1·3·7초에서 오탐 6건, 윈도우 60초에서는 40초
간격까지도 6건을 낸다(정밀도 0.913 → F1 약 0.95). 임계값 3은 같은 실험의 모든
간격·모든 윈도우에서 오탐 0건이다. 학습 데이터에서 확실한 0.008 을 내주고, 서로 다른
가입자 둘을 가까이 조회하는 평범한 정상 패턴에서 0.05 를 잃을 위험을 없앤 것이다.

윈도우 60초는 학습 데이터 안에서 20초와 결과가 같다(둘 다 62/63, 오탐 0). 공격 root
의 최대 간격이 6.4초라 더 짧아도 되지만, 임계값이 3이면 윈도우를 넓혀도 합성 실험에서
오탐이 0이므로 더 느린 스윕까지 견디게 넓은 쪽을 택했다. 윈도우 5초는 임계값 3에서
46/63 으로 급락한다.

특정 주소, 가입자 id, 바인딩 id, 포트, 시각은 기억하지 않는다. 기억하는 것은 컬렉션
경로 1개, 정상에 존재하는 읽기 형태 1개, 한 윈도우가 허용하는 조회 키 개수 1개뿐이다.
쿼리 파라미터는 정렬해서 비교하므로 순서가 달라도 같은 조회로 센다.

비용은 build 0.10ms, detect 0.20us/이벤트로 측정했다. 윈도우는 키별 잔여 개수를 증분으로
관리해서 이벤트당 상수 시간이다.
"""
