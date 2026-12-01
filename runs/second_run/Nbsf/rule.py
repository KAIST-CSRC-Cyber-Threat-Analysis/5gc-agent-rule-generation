# BSF 바인딩 열거(binding harvesting) 탐지 규칙: Nbsf 조회의 모양과 키 팬아웃으로 판정한다.
import re

IFACE = "Nbsf"

# 인터페이스 전체에서 서로 다른 조회 키를 세는 두 개의 슬라이딩 윈도(초).
# 좁은 창: 정상 조회는 '한 주소를 재시도'하는 버스트라 어떤 짧은 창에서도 키가 1개다.
#          공격은 첫 이동에서 곧바로 다른 키로 넘어가므로 여기서 잡힌다.
# 넓은 창: 느리게 훑는 열거를 놓치지 않기 위한 백스톱.
NEAR_WINDOW_S = 10
NEAR_KEYS = 2
FANOUT_WINDOW_S = 120
FANOUT_KEYS = 3

_BINDING_RE = re.compile(r"/nbsf-management/v\d+/pcfBindings")


def _is_binding_read(event):
    """이 이벤트가 BSF 바인딩 '조회' 요청인지. SCP 중계 구간은 원 요청이 아니므로 제외."""
    if event.get("method") != "GET":
        return False
    if not _BINDING_RE.search(event.get("path") or ""):
        return False
    return event.get("src_nf") != "SCP"


def _split(path):
    """조회 경로를 (모양, 키) 로 쪼갠다. 키는 팬아웃을 세는 단위다."""
    base, _, query = path.partition("?")
    base = base.rstrip("/")
    tail = base.rsplit("/", 1)[-1]
    if tail != "pcfBindings":
        return "by-id", "id:" + tail        # /pcfBindings/{bindingId} 를 직접 읽음
    if not query:
        return "collection", "coll"         # 키 없이 컬렉션 전체를 읽음
    return "query", "q:" + "&".join(sorted(x for x in query.split("&") if x))


def build(train_normal):
    """정상 트래픽에서 '정당한 조회 모양' 집합만 뽑아 둔다."""
    shapes = set()
    for event in train_normal:
        if _is_binding_read(event):
            shapes.add(_split(event.get("path") or "")[0])
    return {
        "normal_read_shapes": shapes,   # 학습 정상에서는 {"query"} 하나뿐이다
        "reads": [],                    # 최근 조회 [(ts, key)] — 발신자를 가리지 않는다
    }


def detect(event, ctx):
    if not _is_binding_read(event):
        return False

    ts = event.get("ts")
    if ts is None:
        return False

    shape, key = _split(event.get("path") or "")

    # 인터페이스 전체의 최근 조회 키 윈도를 갱신한다.
    # 발신자별로 세지 않는 이유는, 신원이 검증되지 않는 구간이라 공격자가 user_agent 를
    # 바꾸는 것만으로 발신자별 카운터를 피할 수 있기 때문이다. 실제로 이 캠페인의
    # 마지막 두 건은 발신자를 AMF 로 바꿔서 들어온다.
    reads = [x for x in ctx["reads"] if x[0] >= ts - FANOUT_WINDOW_S * 1000]
    reads.append((ts, key))
    ctx["reads"] = reads

    # (1) 정상에 없던 조회 모양: 키 없는 컬렉션 덤프, 바인딩 id 직접 읽기.
    #     미지의 질의 키 이름(?supi= 등)은 여기서 튕기지 않는다 — 정상 조회 표본이
    #     7건뿐이라 키 이름 화이트리스트는 근거가 얇다. 그쪽은 팬아웃으로 잡는다.
    if shape != "query" and shape not in ctx["normal_read_shapes"]:
        return True

    # (2) 몇 초 안에 조회 대상이 바뀜. 정상 조회는 한 주소를 두드리는 재시도라
    #     좁은 창에서 키가 절대 늘지 않는다.
    near = ts - NEAR_WINDOW_S * 1000
    if len({k for t, k in reads if t >= near}) >= NEAR_KEYS:
        return True

    # (3) 백스톱: 느린 열거. 2분 안에 서로 다른 바인딩 3개 이상.
    return len({k for _, k in reads}) >= FANOUT_KEYS


EVIDENCE = """
데이터에서 확인한 것 (train_attack.jsonl 233건 중 attack_root 63건, train_normal.jsonl 301건).
정상·공격을 시각순으로 합친 스트림에서 재생해 attack_root 63/63 적중, 정상 301건 중 오탐 0건.

먼저 신원 필드를 확인했고, 아무것도 가르지 못했다. attack_root 63건 중 61건이
src_nf=user_agent="PCF" 이고, 정상 301건은 user_agent 가 301/301 "PCF", src_nf 는
PCF 153 / 중계 SCP 148 이다. 나머지 2건은 아예 AMF 를 자칭한다 — 검증되지 않는 값이므로
발신자별 카운터도 쓰지 않았다.

'관련성' 후보를 두 개 재 봤고 둘 다 갈라지지 않아서 버렸다.
  - 활성 바인딩 여부: 정상 GET 6건이 조회한 10.45.0.31 은 조회 시점에 이미 DELETE 된
    주소였다(그 시점 활성 바인딩 12개에 없음). 즉 정상 조회 자체가 비활성 주소를 본다.
  - 최근성: 정상 GET 의 대상 주소는 마지막 생명주기 이벤트로부터 4,741초 떨어져 있고,
    공격이 훑은 주소의 나이는 415초~5,140초에 걸쳐 있다. 구간이 겹친다.
조회 대상 주소 값 자체도 못 가른다. 공격이 훑은 주소 대부분이 정상 POST 로 실제
등록됐던 주소이고(정상이 등록한 주소는 37개), 정상이 조회한 10.45.0.31 역시
정상 POST 2건으로 등록된 주소다.

가르는 것은 '읽기 행위의 모양과 대상 이동'이다. 이 인터페이스의 정상 용도는
바인딩 등록·해제다. 정상 301건은 POST 154 / DELETE 140 / GET 7 로 조회가 2.3%뿐이고,
attack_root 는 63/63 이 GET 이다. 다만 GET 단독 조건은 정상 7건을 그대로 오탐하므로 안 쓴다.

조건 1 — 정상에 없던 조회 모양.
  정상 GET 7건은 전부 `?ipv4Addr=` 질의다. 키 없이 컬렉션을 GET 하는 것(attack_root 4건)과
  `/pcfBindings/{id}` 를 GET 하는 것(attack_root 6건)은 정상 301건에 0건이다. 정상에서
  `/{id}` 는 DELETE 대상으로만 나온다(140건). build 가 정상에서 뽑은 모양 집합은
  {"query"} 하나이므로 이 두 모양이 미지 모양으로 걸린다.

조건 2 — 좁은 창(10초) 안에서 조회 대상이 바뀜.
  정상 GET 7건은 20.7시간(74,536초) 전체에 걸쳐 1.15초 간격 재시도 버스트 한 번이고,
  6건 모두 같은 주소 10.45.0.31 이다. 정상에서 어떤 10초 창을 잡아도 서로 다른 조회 키는
  항상 1개다. 반면 공격의 첫 요청(10.45.0.30)은 정상 버스트가 끝난 지 1.2초 뒤에 들어와서
  창 안의 키를 2개로 만든다 — 이 조건이 없으면 그 첫 건을 놓친다(직전 버전이 그랬다).
  공격 구간 내부의 키 간격은 최대 6.3초라 10초 창이 전부 덮는다.

조건 3 — 넓은 창(120초) 팬아웃 백스톱.
  attack_root 는 113초 동안 14개 주소 + 4개 바인딩 id + 키 없는 컬렉션을 훑는다.
  느리게 훑어 조건 2 를 빠져나가는 열거를 위해 "120초 안에 서로 다른 키 3개" 를 남겨 뒀다.
  정상은 어떤 크기의 창에서도 키가 1개이므로 이 조건도 오탐 0건이다.
"""
