# BSF 바인딩 열람(Nbsf) 이상 탐지 규칙 — 정상 프로파일에 없는 오퍼레이션과 조회 키 스윕을 잡는다

from collections import deque

IFACE = "Nbsf"

# 조회 키 폭(distinct lookup key) 을 세는 슬라이딩 윈도우 길이(ms)
WINDOW_MS = 45_000


def _shape(event):
    """이벤트를 (메서드, 리소스 형태) 로 축약한다. 가입자 식별자·id 값은 버린다."""
    path = event.get("path") or ""
    base, _, query = path.partition("?")
    segs = [s for s in base.split("/") if s]
    if not segs:
        return None
    if segs[-1].isdigit():
        form, resource = "item", segs[:-1]        # /pcfBindings/{bindingId}
    elif query:
        form, resource = "search", segs           # /pcfBindings?ipv4Addr=...
    else:
        form, resource = "collection", segs       # /pcfBindings
    return (event.get("method"), "/".join(resource), form)


def _lookup_key(event):
    """읽기 요청이 겨냥한 바인딩 식별자. 값 자체를 기억하지 않고 폭을 세는 데만 쓴다."""
    path = event.get("path") or ""
    base, _, query = path.partition("?")
    if query:
        return "q:" + query
    segs = [s for s in base.split("/") if s]
    if segs and segs[-1].isdigit():
        return "id:" + segs[-1]
    return "all:" + base


def build(train_normal):
    """정상 트래픽에서 (1) 허용 오퍼레이션 집합, (2) 한 윈도우 안에서 관측된 조회 키 폭의 상한을 뽑는다."""
    shapes = set()
    reads = []
    for e in train_normal:
        if e.get("iface") != IFACE:
            continue
        s = _shape(e)
        if s:
            shapes.add(s)
        if e.get("method") == "GET":
            reads.append((e.get("ts"), _lookup_key(e)))

    # 정상 읽기 요청이 한 윈도우 안에서 건드린 서로 다른 바인딩 키의 최대 개수 (투 포인터)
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
        max_breadth = max(max_breadth, len(counts))

    return {
        "shapes": shapes,
        "breadth_threshold": max_breadth + 1,   # 정상이 보인 폭보다 넓으면 스윕
        "window": deque(),                      # [(ts, key)] — detect 가 유지하는 상태
    }


def detect(event, ctx):
    if event.get("iface") != IFACE:
        return False

    # 프록시가 되물은 홉(SCP 발신)은 원 요청의 복사본이다. 원 요청만 본다.
    if event.get("src_nf") == "SCP":
        return False

    shape = _shape(event)
    if shape is None:
        return False

    # (1) 정상 프로파일에 없는 오퍼레이션 — 바인딩 단건 읽기·컬렉션 통째 읽기
    if shape not in ctx["shapes"]:
        return True

    if event.get("method") != "GET":
        return False

    # (2) 조회 키 스윕 — 최근 윈도우 안에서 서로 다른 바인딩을 정상보다 넓게 훑는가
    ts = event.get("ts") or 0
    win = ctx["window"]
    win.append((ts, _lookup_key(event)))
    cutoff = ts - WINDOW_MS
    while win and win[0][0] < cutoff:
        win.popleft()

    return len({k for _, k in win}) >= ctx["breadth_threshold"]


EVIDENCE = """
Nbsf(BSF 바인딩 관리) 정상 트래픽은 PCF 의 바인딩 생애주기 그 자체다. 정상 301건은
POST /pcfBindings 154건, DELETE /pcfBindings/{id} 140건, 그리고 GET
/pcfBindings?ipv4Addr=... 7건뿐이다. 공격 root 63건은 전부 GET 이다.

신원 필드는 아무것도 가르지 못한다. root 63건 중 61건이 src_nf=PCF, user_agent=PCF 로
정상 301건과 완전히 같고 나머지 2건만 AMF 를 자칭한다. 그래서 신원은 읽지 않는다.
"GET 이면 공격" 도 함정이다. 정상 GET 7건은 공격 버스트가 시작되기 1.2초 전에 끝나는
같은 성격의 조회 버스트라서, 그렇게 쓰면 정상 7건을 그대로 오탐한다(F1 0.947).

실제로 가르는 것은 두 가지이고, 둘 다 build 가 정상 트래픽에서 뽑아낸다.

(1) 오퍼레이션 형태. 정상 GET 7건은 전부 ?ipv4Addr= 검색이다. 바인딩을 id 로 단건
    읽는 GET /pcfBindings/{id} 와 컬렉션을 통째로 읽는 GET /pcfBindings 는 정상 301건에
    0건, 공격 root 에 각각 6건과 4건 있다. build 가 정상에서 뽑은 형태 집합
    {(POST,collection), (DELETE,item), (GET,search)} 에 없으면 발사 — root 10건 탐지,
    정상 오탐 0건.

(2) 조회 폭. 정상 GET 7건이 물어본 주소는 10.45.0.31 하나뿐이다. 74,536초 전체에 걸쳐
    서로 다른 조회 키가 1개라는 뜻이다. 공격은 113초 동안 서로 다른 14개 주소를 훑는다.
    build 는 정상에서 45초 윈도우당 최대 조회 키 폭 = 1 을 측정해 임계값을 2로 잡고,
    detect 는 최근 45초 안의 서로 다른 조회 키가 2개 이상이면 발사한다 — 나머지 root
    53건을 전부 탐지.

합계: 시간순 병합 스트림에서 root 63/63 탐지, 정상 301건 중 오탐 0건
(정밀도 1.000, 재현율 1.000). 공격 파일만 단독으로 흘리면 62/63 인데, 스윕의 첫 건은
아직 폭이 1이라 놓친다.

윈도우 길이는 45초로 잡았다. 공격 root 의 최대 간격이 6.4초라 20초만 넘으면 학습
데이터에서는 63/63 이 나오지만, 윈도우를 넓혀도 오탐이 늘지 않는 것을 확인했다.
정상 조회 버스트를 일부러 공격 직후로 옮겨 최악의 배치를 만들어 보면 오탐 6건이
생기는데, 이 값이 윈도우 10초/45초/90초에서 모두 같았다. 오염 구간이 윈도우가 아니라
정상 버스트 자신의 길이(6초)로 묶이기 때문이다. 그래서 넓은 윈도우는 비용 없이 더
느린 스윕까지 견딘다. 그 최악의 배치에서도 F1 0.947 로, "GET 이면 공격" 규칙과 같다.

src_nf=SCP 인 홉은 프록시가 되물은 복사본이라 건너뛴다. 덕분에 Nbsf attack_derived
미러 홉 21건에는 한 번도 발사하지 않는다(측정값 0건). 프록시를 거치지 않고 BSF 로
직접 간 root 1건은 dst_nf 가 아니라 src_nf 로 걸러서 그대로 잡힌다.

특정 주소, 가입자 id, 포트, 시각은 기억하지 않는다. 기억하는 것은 정상에 존재하는
오퍼레이션 형태 3개와 한 윈도우가 허용하는 조회 키 개수 1개뿐이다.
비용은 이벤트당 0.28us, build 0.10ms 로 측정됐다.
"""
