# N10(UDM 가입자 데이터) 인터페이스에서 가입자 정보 수집(하베스팅)을 탐지하는 규칙
import re
from urllib.parse import urlsplit, parse_qs

IFACE = "N10"

W_FLOOR, W_CEIL = 10000, 25000  # 정상에서 유도한 윈도를 가두는 범위
W_FALLBACK = 19000              # 정상에 가입자 전환이 없을 때 쓰는 기본 윈도
DISTINCT_SUBS = 2               # 윈도 안에서 몇 명 이상이면 스윕으로 보는가
GRACE = 10000                   # 등록 이벤트 직후 이만큼은 그 가입자의 절차 안으로 본다
MAX_TRACKED = 4096              # lastreg 이 무한정 자라지 않도록 가두는 상한

_SUB_RE = re.compile(r"(?:imsi|suci|msisdn|nai|extid|imei|impi|impu)-[^/?]+", re.I)
_NUM_RE = re.compile(r"/\d+(?=/|$)")


def _template(path):
    """가입자 식별자와 인스턴스 번호를 지운 경로 템플릿."""
    return _NUM_RE.sub("/{n}", _SUB_RE.sub("{id}", path))


def _shape(event):
    """(메서드, 경로 템플릿, 발신 NF, 수신 NF) 와 질의 인자 이름 집합."""
    u = urlsplit(event.get("path") or "")
    key = (event.get("method"), _template(u.path), event.get("src_nf"), event.get("dst_nf"))
    return key, frozenset(parse_qs(u.query))


def _subject(event):
    m = _SUB_RE.search(event.get("path") or "")
    return m.group(0).lower() if m else None


def _is_consumer_read(event):
    """소비자 NF 가 UDM 가입자 데이터를 읽는 요청인가. SCP 가 중계한 다리는 제외."""
    path = event.get("path") or ""
    return (
        event.get("method") == "GET"
        and path.startswith("/nudm-")
        and event.get("src_nf") != "SCP"
    )


def _is_registration(event):
    """PDU 세션 절차의 등록·해제. 이것이 그 가입자에게 절차가 있었다는 유일한 증거다."""
    path = (event.get("path") or "").split("?")[0]
    return event.get("method") in ("PUT", "DELETE") and "smf-registrations" in path


def build(train_normal):
    # 1) 정상에 등장한 요청 서명과, 그 서명이 언제나 달고 있던 질의 인자(교집합).
    seen = set()
    always = {}
    for e in train_normal:
        if not (e.get("path") or "").startswith("/nudm-"):
            continue
        key, qkeys = _shape(e)
        seen.add(key)
        always[key] = qkeys if key not in always else (always[key] & qkeys)

    # 2) 윈도를 정상에서 직접 잰다. "정상이 서로 다른 가입자로 옮겨 갈 때 보여준
    #    간격"의 10퍼센타일의 절반. 최솟값이 아니라 10퍼센타일을 쓰는 이유는
    #    정상 한 건이 유난히 촘촘해도 윈도가 무너지지 않게 하기 위함이다.
    gaps = []
    prev = None
    for e in sorted((x for x in train_normal if _is_consumer_read(x)), key=lambda x: x["ts"]):
        s = _subject(e)
        if prev is not None and prev[1] != s:
            gaps.append(e["ts"] - prev[0])
        prev = (e["ts"], s)
    if gaps:
        gaps.sort()
        window = gaps[len(gaps) // 10] // 2
    else:
        window = W_FALLBACK
    window = max(W_FLOOR, min(W_CEIL, window))

    return {
        "seen": seen,
        "always": always,
        "window": window,
        "recent": [],    # [(ts, subject)] — 윈도 안의 가입자 읽기
        "lastreg": {},   # subject -> 그 가입자의 마지막 등록·해제 시각
    }


def detect(event, ctx):
    ts = event.get("ts")
    if ts is None:
        return False

    # 등록·해제는 발화 대상이 아니지만, 어느 가입자에게 절차가 있었는지를 기록한다.
    if _is_registration(event):
        subject = _subject(event)
        if subject is not None:
            lastreg = ctx["lastreg"]
            if len(lastreg) >= MAX_TRACKED:
                for k in [k for k, v in lastreg.items() if ts - v > GRACE]:
                    del lastreg[k]
            lastreg[subject] = ts
        return False

    if not _is_consumer_read(event):
        return False

    key, qkeys = _shape(event)
    # 정상이 한 번도 보인 적 없는 서명이거나, 정상이라면 늘 붙던 범위 인자가 빠진 읽기.
    if key not in ctx["seen"] or not (ctx["always"][key] <= qkeys):
        return True

    window = ctx["window"]
    recent = ctx["recent"]
    subject = _subject(event)
    if subject is not None:
        recent.append((ts, subject))
    while recent and ts - recent[0][0] > window:
        recent.pop(0)

    # 이 읽기가 자기 가입자의 절차 안에 있다면(방금 등록·해제가 있었다면) 정상 절차의
    # 일부다. 세션 중 재조회와 해제 직후 마무리 조회가 여기 해당한다.
    last = ctx["lastreg"].get(subject)
    if last is not None and ts - last <= GRACE:
        return False

    # 절차 밖에서, 정상이 보인 적 없는 속도로 서로 다른 가입자를 훑는 스윕.
    return len({s for _, s in recent}) >= DISTINCT_SUBS


EVIDENCE = """\
N10 의 정상 151건은 PDU 세션 절차 그 자체이고 서명이 6개뿐이다.
GET /nudm-sdm/v2/{id}/sm-data 47건(질의 인자 순서만 두 가지), PUT .../smf-registrations/{n}
25건, DELETE 같은 경로 27건. PUT·DELETE 는 SMF->SCP 와 SCP->UDM 두 다리로 각각 찍혀
합계 151건이다. sm-data 조회 47건은 예외 없이 SMF->SCP 이고 dnn 과 single-nssai 를 달고 있다.

신원 필드는 아무것도 가르지 못한다. (src_nf, dst_nf, user_agent) = (SMF, SCP, SMF) 가
정상 99건, 공격 근원 54건으로 양쪽 최다 조합이다. 가입자 식별자도 마찬가지여서 공격이
건드린 12명 중 10명이 정상에도 나온다. 결정적으로, 오탐 1건(ts 1788840945630)과 관측 가능한
일곱 필드가 **완전히 같은** attack_root 가 3건 있다(-8.02초, -23.02초, -27.29초). 시각을 빼면
구별할 수 없고, 그 정상 건은 공격 버스트 한가운데에 놓여 있다. 인과적으로 가를 수 없는
1건이므로 이것이 이 데이터에서의 정밀도 상한이다.

가르는 것은 두 가지다.

(1) 정상 프로파일 밖의 읽기 — 근원 67건 중 18건, 정상 151건 중 0건. 속도와 무관하게 잡힌다.
    - GET .../smf-select-data 5건: 정상에 없는 자원.
    - GET .../registrations/smf-registrations/{n} 5건: 정상에서 등록 자원은 PUT·DELETE
      로만 쓰인다. GET 은 0건.
    - dnn·single-nssai 가 모두 빠진 맨 sm-data 조회 5건: 정상 47건은 전부 두 인자를 단다.
      build 가 "그 서명이 늘 붙이던 인자"를 교집합으로 뽑아 두고 그게 빠질 때만 발화하므로,
      인자가 더 붙는 정상 변형에는 둔감하다.
    - AMF->SCP sm-data 2건: 정상에서 sm-data 를 읽는 것은 SMF 뿐이다.
    - SMF->UDM 직결 1건: 정상 151건은 전부 SCP 를 경유한다.

(2) 절차 밖의 가입자 폭 — 나머지 49건을 가르는 핵심 지표.
    "직전에 읽은 가입자와 다른 가입자를 읽기까지의 간격"을 재면
      정상: 전환 27회, 최솟값 31.7초, 10퍼센타일 39.2초, 중앙값 71.3초.
      공격: 전환 51회, 중앙값 1.18초, 95퍼센타일 6.49초, 최댓값 6.57초.
    두 분포 사이가 6.57초와 31.7초로 완전히 비어 있다. 윈도는 상수가 아니라 build 가
    정상 전환 간격의 10퍼센타일의 절반으로 유도하고 [10초, 25초] 로 가둔다. 이 데이터에서는
    19.6초로, 빈 구간의 한가운데다. 실제로 13~28초 어디를 써도 F1 0.9926 으로 같다.
    같은 가입자를 연달아 읽는 것은 정상에도 있으므로(정상 706 은 세션 중 1.1초 간격으로
    5번 재조회한다) 횟수가 아니라 *서로 다른* 가입자 수를 센다.

(3) 절차 유예. 같은 가입자의 등록·해제가 10초 안에 있었던 읽기는 (2)에서 면제한다.
    정상 조회 47건 중 14건이 여기 해당한다(세션 중 재조회, 해제 0.42초 뒤 마무리 조회).
    공격 근원은 67건 전부가 같은 가입자의 마지막 등록 이벤트로부터 최소 61.4초 떨어져 있다.
    30초로 넓혀도 면제되는 공격은 0건이므로 6배의 여유가 있다. 학습 데이터 점수는 유예가
    있으나 없으나 같지만(TP 67, FP 1), 정상 절차가 겹쳐 돌아가는 상황을 합성해 보면
    오탐이 절반으로 준다(8배 압축 37건->20건, 세션 3중첩 104건->64건). 공짜로 얻는 여유다.

검증. 두 캡처는 시각이 겹친다(정상 151건 중 80건이 공격 구간 안에 있다). 실제 배치와 같게
334건을 하나의 시각순 스트림으로 흘려 넣고 쟀다.
  attack_root 67건 전부 탐지, 정상 151건 중 오탐 1건, 파생 116건 중 발화 0건.
  정밀도 0.985, 재현율 1.000, F1 0.9926. 정상만 흘리면 오탐 0건이다.

강건성. 정상 sm-data 조회에 인자(plmn-id, supported-features)를 덧붙여도 오탐 0건이다 —
인자 조건이 "일치"가 아니라 "포함"이기 때문이다. 공격을 등간격으로 늦추면 합친 스트림에서
2배 65/67, 4배 62/67, 6배 57/67 로 완만하게 떨어진다(F1 0.956 / 0.939 / 0.891). 전환 간격이
윈도 19.6초를 넘어가기 시작하면 (2)가 아니라 (1)만 남기 때문이다.
한 가지는 분명히 해 둔다. 공격만 따로 흘리면 67건 중 65건이다. 캠페인 맨 앞의 두 건
(같은 가입자 701 의 연속 조회)은 그때까지 창에 다른 가입자가 없어 (2)가 성립하지 않는다.
합친 스트림에서 이 두 건이 잡히는 것은 창 안에 정상의 다른 가입자 조회가 들어 있기
때문이다. 배치 조건은 합친 스트림이므로 67/67 이 맞는 숫자이지만, 그 두 건은 주변 트래픽에
기대어 잡힌다는 뜻이다. 이전 판에 있던 "발화 직후 한 윈도 안의 읽기도 발화" 라는 여파 절은 빼기 전후
숫자가 TP 67 / FP 1 로 완전히 동일해 실제로 잡는 것이 하나도 없었으므로, 오탐 위험만 남는
장치로 보고 제거했다. 임계치를 이 캡처에 맞춰 외우지 않기 위해 윈도는 build 가 정상에서
유도하며, 가입자 식별자·포트·시각 같은 개별 값은 어떤 조건에도 쓰지 않는다.
"""
