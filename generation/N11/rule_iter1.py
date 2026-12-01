# N11 SM-context 열거·무단 조회 탐지 규칙 (활성 절차 결합성 + 열거 폭)
import re

IFACE = "N11"

# /nsmf-pdusession/v1/sm-contexts/{id}[/{op}]
_SM = re.compile(r"^/nsmf-pdusession/v1/sm-contexts/(\d+)(?:/([a-z\-]+))?$")

# 컨텍스트가 '살아서 절차를 돌고 있다'는 증거가 되는 오퍼레이션
_PROC_OPS = ("modify", "release")
# 남의 세션 내용을 꺼내오는 읽기 오퍼레이션
_READ_OPS = ("retrieve",)

READ_WINDOW_MS = 60_000   # 열거 폭을 세는 트레일링 윈도우


def _classify(event):
    """(sm_context_id, 'read'|'proc'|None) 반환."""
    path = event.get("path")
    if not path:
        return None, None
    m = _SM.match(path)
    if not m:
        return None, None
    ctx_id, op = m.group(1), m.group(2)
    if op is None:
        return ctx_id, ("read" if event.get("method") == "GET" else None)
    if op in _READ_OPS:
        return ctx_id, "read"
    if op in _PROC_OPS:
        return ctx_id, "proc"
    return ctx_id, None


def build(train_normal):
    """정상 트래픽에서 '합법적인 읽기'가 넘지 않는 한계치를 뽑아낸다.

    두 가지를 잰다.
      1) 읽기가 같은 컨텍스트의 직전 절차로부터 얼마나 떨어져 있는가
      2) 한 윈도우 안에서 서로 다른 컨텍스트를 몇 개나 읽는가
    """
    last_proc = {}
    reads = []
    max_gap_ms = 0
    max_distinct = 1

    for e in sorted(train_normal, key=lambda x: x.get("ts") or 0):
        ctx_id, cls = _classify(e)
        ts = e.get("ts")
        if ctx_id is None or ts is None:
            continue
        if cls == "read" and e.get("src_nf") != "SCP":
            reads = [r for r in reads if ts - r[0] <= READ_WINDOW_MS]
            max_distinct = max(max_distinct, len({r[1] for r in reads} | {ctx_id}))
            prev = last_proc.get(ctx_id)
            if prev is not None:
                max_gap_ms = max(max_gap_ms, ts - prev)
            reads.append((ts, ctx_id))
        elif cls == "proc":
            last_proc[ctx_id] = ts

    return {
        # 정상 최대치(6.5s)의 2배, 최소 15초를 '절차가 없다' 문턱으로
        "stale_ms": max(2 * max_gap_ms, 15_000),
        # 정상 최대 distinct(1)보다 2 많아야 '열거'로 본다
        "enum_distinct": max_distinct + 2,
        "last_proc": {},   # 탐지 스트림에서 관찰한 컨텍스트별 마지막 절차 시각
        "reads": [],       # 트레일링 윈도우 안의 (ts, ctx_id)
        "profile": {"normal_max_gap_ms": max_gap_ms, "normal_max_distinct": max_distinct},
    }


def detect(event, ctx):
    if event.get("iface") not in (None, IFACE):
        return False

    ctx_id, cls = _classify(event)
    ts = event.get("ts")
    if ctx_id is None or ts is None:
        return False

    if cls == "proc":
        # 절차가 돌았다 = 이 컨텍스트는 지금 살아 있다
        ctx["last_proc"][ctx_id] = ts
        return False

    if cls != "read":
        return False

    # SCP 발신은 프록시가 되물은 파생 요청이다. 원본 요청만 본다.
    if event.get("src_nf") == "SCP":
        return False

    reads = ctx["reads"]
    while reads and ts - reads[0][0] > READ_WINDOW_MS:
        reads.pop(0)
    distinct = len({r[1] for r in reads} | {ctx_id})
    reads.append((ts, ctx_id))

    # (A) 진행 중인 절차가 없는 컨텍스트를 읽는다
    prev = ctx["last_proc"].get(ctx_id)
    if prev is not None and ts - prev > ctx["stale_ms"]:
        return True

    # (B) 짧은 시간에 서로 다른 컨텍스트를 훑는다 = 열거
    return distinct >= ctx["enum_distinct"]


EVIDENCE = """
N11 에서 신원은 아무것도 가르지 못한다. user_agent 는 attack_root 56건이 AMF 52 / UDM 3 /
SMF 1 을 자칭하고, 정상 968건은 AMF 722 / SMF 246 이다. 공격이 쓴 이름은 전부 정상에도
있는 이름이고, SCP 프록시 뒤라 아무도 검증하지 않는다. 경로 속 sm-context id 도 마찬가지다.
공격이 건드린 id 는 1~8,10,11,12 인데 정상 트래픽도 id 1~37 을 전부 쓴다. 그래서 값이 아니라
'그 요청이 그 순간 말이 되는가' 를 봤다.

무엇이 갈리는가. N11 정상 트래픽 968건 중 961건이 POST(생성 173, modify 448, release 94,
n1-n2-messages 192, sm-context-status 54)이고, 세션 내용을 읽는 요청은 단 7건 —
GET /sm-contexts/{id} 뿐이며 그중 1건은 SCP 가 되물은 파생 구간이라 원본은 6건이다.
POST /sm-contexts/{id}/retrieve 는 정상 968건에 0번 나온다. 반면 attack_root 56건은
전부 읽기다 (GET 34 + retrieve 22). 즉 이 인터페이스에서 읽기 자체가 희귀하다.

그 희귀한 정상 읽기 6건은 모두 '진행 중인 절차에 붙어' 있었다. 같은 sm-context 의 직전
modify/release 로부터 0.6 / 1.9 / 3.0 / 4.2 / 5.4 / 6.5 초 떨어져 있었고 최대가 6483ms 다.
그리고 정상은 어떤 60초 창에서도 서로 다른 컨텍스트를 1개까지만 읽었다 (6건 전부 id=1).
공격은 둘 다 깬다. 97.5초 동안 11개 컨텍스트를 훑으면서, 대부분 그 컨텍스트에서 마지막
절차가 돈 지 한참 지난 시점에 읽는다 (중앙값 41초, 최대 65957초).

규칙은 이 두 관계만 본다. (A) 읽는 컨텍스트의 직전 절차가 stale_ms(정상 최대치 6483ms 의
2배, 하한 15초) 보다 오래됐다. (B) 60초 창에서 읽힌 서로 다른 컨텍스트가 enum_distinct
(정상 최대 1 + 2 = 3) 이상이다. 문턱은 build 가 정상 트래픽에서 직접 계산한다.

검증 결과 (정상 968 + 공격 150 을 ts 순으로 합쳐 스트리밍):
  attack_root  TP 56 / 56,  놓친 것 0
  normal       FP 0 / 968   (정상만 흘렸을 때도 0)
  precision 1.000, recall 1.000, F1 1.000
두 조건은 서로를 메운다. A 단독 발화 4건, B 단독 발화 6건, 겹침 46건 — 어느 한쪽만으로는
56건을 채우지 못한다. stale_ms 10~40초, enum_distinct 2~4 범위에서 결과는 56/0 으로
동일해 문턱에 민감하지 않다. 파생 이벤트(attack_derived 94건) 에는 발화하지 않는다 —
SCP 발신 구간을 걸러 원본 요청만 세기 때문이다.
""".strip()
