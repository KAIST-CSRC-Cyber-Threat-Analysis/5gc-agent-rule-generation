# N12 인증 개시 요청을 속도·미확인 누적·본문 구조 세 관점으로 보고 인증 폭주를 탐지하는 IDS 규칙
import json
from collections import deque

IFACE = "N12"

AUTH = "/nausf-auth/v1/ue-authentications"
CONF_SUFFIX = "/5g-aka-confirmation"

SHORT_W = 3000      # ms, 붙어서 들어온 두 건을 잡는 창
LONG_W = 30000      # ms, 지속 속도를 보는 창
UNCONF_W = 60000    # ms, 확인되지 않은 인증을 세는 창


def _base(event):
    path = event.get("path") or ""
    return path.split("?")[0].rstrip("/")


def _is_origin_leg(event):
    """SCP 가 중계한 사본이 아니라, 발신자가 실제로 보낸 N12 레그인가."""
    return event.get("iface") == IFACE and event.get("src_nf") != "SCP"


def _is_auth_start(event):
    return (
        _is_origin_leg(event)
        and event.get("method") == "POST"
        and _base(event) == AUTH
    )


def _is_confirmation(event):
    if not _is_origin_leg(event):
        return False
    p = _base(event)
    return p.startswith(AUTH + "/") and p.endswith(CONF_SUFFIX)


def _body(event):
    """raw_body 를 dict 로. JSON 이 아니면 None."""
    raw = event.get("raw_body")
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    if not raw.startswith("{"):
        return None
    try:
        obj = json.loads(raw)
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def _suci_shape(body):
    """SUCI 에서 가입자 식별 부분을 뺀 구조만 뽑는다 -> (보호 스킴 id, 홈망 공개키 id).

    가입자 식별자(스킴 출력)는 일부러 버린다. 학습 파일의 특정 가입자를 외우지 않기 위해서다.
    SUCI 가 아니거나(SUPI 평문 등) 형식이 어긋나면 None.
    """
    if not body:
        return None
    s = body.get("supiOrSuci")
    if not isinstance(s, str) or not s.startswith("suci-"):
        return None
    parts = s.split("-")
    if len(parts) < 8:
        return None
    return (parts[5], parts[6])


def _window_max(stamps, w):
    """정상 트래픽에서 폭 w 창 안에 들어온 최대 건수."""
    best = 0
    left = 0
    for i, t in enumerate(stamps):
        while stamps[left] < t - w:
            left += 1
        best = max(best, i - left + 1)
    return best


def build(train_normal):
    starts = [e for e in train_normal if _is_auth_start(e)]
    stamps = sorted(e["ts"] for e in starts if e.get("ts") is not None)

    # 정상 인증 개시 본문에 예외 없이 들어 있던 키 집합
    key_sets = [set(b.keys()) for b in (_body(e) for e in starts) if b]
    required_keys = set.intersection(*key_sets) if key_sets else set()

    # 정상에서 관측된 SUCI 구조(스킴 id, 공개키 id)
    shapes = {_suci_shape(_body(e)) for e in starts}
    shapes.discard(None)

    return {
        "short_th": max(2, _window_max(stamps, SHORT_W) + 1),
        "long_th": max(3, _window_max(stamps, LONG_W) + 1),
        "unconf_th": max(3, _window_max(stamps, UNCONF_W) + 1),
        "required_keys": required_keys,
        "shapes": shapes,
        "recent": deque(),    # 최근 인증 개시 시각
        "unconf": deque(),    # 아직 확인 응답이 짝지어지지 않은 인증 개시 시각
    }


def detect(event, ctx):
    # 확인(PUT/DELETE 5g-aka-confirmation)은 미확인 큐를 하나 비운다
    if _is_confirmation(event):
        if ctx["unconf"]:
            ctx["unconf"].popleft()
        return False

    if not _is_auth_start(event):
        return False

    ts = event.get("ts")
    if ts is None:
        return False

    recent = ctx["recent"]
    recent.append(ts)
    while recent and recent[0] < ts - LONG_W:
        recent.popleft()

    unconf = ctx["unconf"]
    while unconf and unconf[0] < ts - UNCONF_W:
        unconf.popleft()
    unconf.append(ts)

    long_n = len(recent)
    short_n = sum(1 for u in recent if u >= ts - SHORT_W)

    if short_n >= ctx["short_th"]:
        return True
    if long_n >= ctx["long_th"]:
        return True
    if len(unconf) >= ctx["unconf_th"]:
        return True

    # 구조 이상: 정상 본문에 항상 있던 키가 빠졌거나, 정상에 없던 SUCI 보호 스킴이다
    body = _body(event)
    if body is None:
        return False
    if not ctx["required_keys"] <= set(body.keys()):
        return True
    shape = _suci_shape(body)
    if shape is not None and ctx["shapes"] and shape not in ctx["shapes"]:
        return True

    return False


EVIDENCE = """
학습 데이터의 N12 공격 루트 60건은 전부 `POST /nausf-auth/v1/ue-authentications` 이고,
정상에도 같은 메서드·같은 경로가 59건 있다. 신원 필드는 전혀 갈라지지 않는다. 루트의
src_nf 는 AMF 58 / SMF 2, user_agent 도 AMF 58 / SMF 2 인데 정상은 user_agent 가 249건
모두 AMF 다. 즉 공격의 대부분이 정상과 똑같이 "AMF 가 SCP 로 보낸 AMF 요청"으로 보인다.
src_nf 나 user_agent 를 읽는 조건은 여기서 아무것도 구분하지 못한다.

SCP 가 중계한 사본을 뺀 발신 레그만 세면 정상 인증 개시는 33건, 74,505초에 흩어져 있다.
인접 간격 32개를 정렬하면 5,330 / 11,591 / 15,895 / 28,614 / 32,899 ms … 이고 주 주기는
78.6초다. 공격 루트 60건은 106.5초 안에 몰려 있고 간격 중앙값이 1,170ms, 최소 282ms 다.

네 가지 조건을 OR 로 묶었고, 임계값은 전부 정상 트래픽에서 실측해 +1 한 값이다.

1. 3초 창 속도. 정상 최대 1건 -> 임계 2건. 정상 최소 간격 5,330ms 가 창의 1.8배라 정상
   두 건이 한 창에 들어오는 일이 없다.
2. 30초 창 속도. 정상 최대 2건 -> 임계 3건.
3. 60초 창 미확인 인증 누적. 발신 레그 기준으로 인증 개시가 들어오면 큐에 넣고,
   5g-aka-confirmation(PUT/DELETE)이 들어오면 하나 뺀다. 60초보다 오래된 항목은 버린다.
   정상은 이 값이 항상 1 또는 2이고(1이 31회, 2가 2회) 3에 닿은 적이 없다. 공격 파일만
   흘리면 루트 60건 중 58건이 3 이상이며, 값이 1,2,3,…,59 로 단조 증가한다. 정상 발신
   레그에는 인증 개시 33건에 확인이 114건(PUT 50 · DELETE 64) 있어 큐가 비는 쪽으로
   쏠린다. 창으로 만료까지 시키므로 캡처가 일부 누락돼도 값이 위로 흘러가지 않는다.
   이 조건만으로 오탐은 정상 33건 중 0건이다.
4. 본문 구조. 정상 인증 개시 59건의 본문은 예외 없이 supiOrSuci 와 servingNetworkName
   두 키를 갖는다. 공격 루트 5건은 servingNetworkName 이 없다(정상 0건). 또 SUCI 에서
   가입자 식별 부분을 버리고 (보호 스킴 id, 홈망 공개키 id) 만 보면 정상은 33건 전부
   (0,0) 뿐인데, 공격 루트는 (1,1) 10건 · (1,2) 7건 · (2,1) 6건, 합쳐 23건이 정상에
   한 번도 없던 스킴을 쓴다. 둘을 합치면 루트 60건 중 28건이 시간과 무관하게 걸린다.

합산 결과다.
- 공격+정상을 합쳐 시각순으로 흘릴 때. 루트 60/60 탐지, 정상 249건 중 오탐 0.
  precision 1.000 · recall 1.000 · F1 1.000.
- 공격 파일만 흘릴 때. 루트 59/60 탐지, 오탐 0.
- 정상 파일만 흘릴 때. 발화 0/249.

공격만 흘릴 때 놓치는 1건은 폭주의 **첫 요청**이다. 속도 조건은 두 번째 요청이 와야
성립하고, 그 첫 건은 정상 스킴의 정상 형식 본문이라 구조 조건에도 걸리지 않는다. 합친
스트림에서 60/60 이 되는 것은 무관한 정상 인증이 1.2초 앞에 들어와 창을 채워 주기
때문이므로, 평가 트래픽에서 안정적으로 기대할 값은 59/60 으로 본다. 폭주의 첫 한 건을
그 자리에서 알아낼 방법은 이 여덟 필드 안에 없다.

조건별로 따로 돌려 본 결과다. 속도만 59/60(공격 단독) · 60/60(합친 스트림), 미확인
누적만 58/60 · 59/60, 구조만 28/60 · 28/60 이고 셋 다 정상 249건에 대한 오탐은 0이다.
precision 손해 없이 붙였다는 뜻이다.

앞 판(속도 두 조건만)도 학습에서 60/60 이었다. 3·4번을 더한 이유는 속도 조건이 느린
폭주에 약해서다. 루트 60건의 간격만 일정하게 늘려 다시 흘려 보면 이렇게 갈린다.
- 10초 간격. 속도만 60/60, 전체 60/60.
- 16초 간격. 속도만 2/60 으로 무너지는데 전체는 60/60.
- 25초 간격. 속도만 2/60, 전체 59/60.
- 40초 간격. 속도만 1/60, 전체 29/60.
30초 창 임계 3건은 간격이 15초를 넘는 순간 성립하지 않지만, 미확인 누적은 확인 응답이
돌아오지 않는 한 계속 쌓이므로 60초 창 안에서 계속 걸린다. 어느 경우에도 정상 오탐은
0 이었다. 구조 조건은 시간과 완전히 무관해서, 평가 트래픽에서 루트가 드문드문 떨어져
있어도 위조 SUCI 를 쓴 건은 단독으로 잡힌다.

특정 SUPI/SUCI 값, 타임스탬프, 포트는 조건으로 쓰지 않았다. SUCI 는 스킴 출력(가입자를
가리키는 부분)을 일부러 버리고 스킴 id 만 본다. 같은 SUCI 재시도 간격도 보았는데 정상에도
11,591ms 짜리 재인증이 있어 깨끗하게 갈라지지 않아 쓰지 않았다.
""".strip()
