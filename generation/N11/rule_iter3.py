# N11 SM-context 무단 조회·열거 탐지 규칙 (세션 생애주기 결합성 기반)
import re

IFACE = "N11"

# /nsmf-pdusession/v{n}/sm-contexts[/{ctxId}[/{op}]]
# ctxId 는 숫자로 가정하지 않는다 — 배포마다 형식이 다를 수 있다.
_SM = re.compile(r"^/nsmf-pdusession/v\d+/sm-contexts(?:/([^/?]+))?(?:/([^/?]+))?/?$")

WINDOW_MS = 60_000        # 읽기 폭·양을 세는 트레일링 윈도우
DEDUPE_FLOOR_MS = 50      # 프록시 되물음으로 볼 수 있는 최대 지연의 하한


def _parse(path):
    """(ctx_id, op) 반환. sm-context 요청이 아니면 (None, None)."""
    if not path:
        return None, None
    m = _SM.match(path.split("?", 1)[0])
    if not m:
        return None, None
    return m.group(1), m.group(2)


def _is_read(method, op, proc_ops):
    """읽기인가. 컨텍스트 단건 GET, 또는 정상 어휘에 없는 오퍼레이션."""
    if op is None:
        return method == "GET"
    return op not in proc_ops


def build(train_normal):
    """정상 트래픽에서 '합법적인 읽기'의 한계를 직접 잰다.

    1차 통과: 정상이 실제로 쓰는 sm-context 오퍼레이션 어휘, 그리고 프록시가
              같은 요청을 되물을 때까지 걸리는 최대 지연을 모은다.
    2차 통과: 그 어휘로 읽기를 가려내고 (a) 직전 절차와의 간격, (b) 한 윈도우
              안에서 읽힌 서로 다른 컨텍스트 수, (c) 한 윈도우 안의 읽기 총량의
              최대치를 잰다.
    """
    stream = sorted(train_normal, key=lambda x: x.get("ts") or 0)

    # --- 1차: 오퍼레이션 어휘 + 프록시 되물음 지연 ---
    proc_ops = set()
    fwd_delay = 0
    pending = {}
    for e in stream:
        ctx_id, op = _parse(e.get("path"))
        if ctx_id is not None and op is not None and e.get("src_nf") != "SCP":
            proc_ops.add(op)
        ts = e.get("ts")
        if ts is None:
            continue
        key = (e.get("method"), e.get("path"))
        if e.get("src_nf") == "SCP":
            if key in pending:
                fwd_delay = max(fwd_delay, ts - pending.pop(key))
        else:
            pending[key] = ts
    dedupe_ms = max(2 * fwd_delay, DEDUPE_FLOOR_MS)

    # --- 2차: 읽기의 한계치 ---
    last_proc = {}
    recent = {}
    reads = []
    max_gap_ms = 0
    max_distinct = 1
    max_volume = 1
    n_reads = 0
    n_unseen = 0

    for e in stream:
        ts = e.get("ts")
        ctx_id, op = _parse(e.get("path"))
        if ctx_id is None or ts is None:
            continue
        key = (e.get("method"), e.get("path"))
        if e.get("src_nf") == "SCP" and ts - recent.get(key, -1 << 40) <= dedupe_ms:
            continue          # 프록시가 방금 그대로 되물은 구간
        recent[key] = ts

        if not _is_read(e.get("method"), op, proc_ops):
            if op is not None:
                last_proc[ctx_id] = ts
            continue

        n_reads += 1
        reads = [r for r in reads if ts - r[0] <= WINDOW_MS]
        max_distinct = max(max_distinct, len({r[1] for r in reads} | {ctx_id}))
        max_volume = max(max_volume, len(reads) + 1)
        reads.append((ts, ctx_id))
        if ctx_id in last_proc:
            max_gap_ms = max(max_gap_ms, ts - last_proc[ctx_id])
        else:
            n_unseen += 1

    return {
        "proc_ops": proc_ops,
        "dedupe_ms": dedupe_ms,
        # 정상 최대 간격의 3배, 하한 20초를 '진행 중인 절차가 없다' 문턱으로
        "stale_ms": max(3 * max_gap_ms, 20_000),
        # 정상 최대 폭보다 2 많아야 '열거'로 본다
        "enum_distinct": max_distinct + 2,
        # 정상 최대 총량의 2배 + 1 을 '읽기 폭주' 문턱으로
        "flood_reads": max(2 * max_volume + 1, 10),
        # --- 런타임 상태 ---
        "last_proc": {},   # ctx_id -> 마지막 절차 시각
        "released": set(),  # release 로 닫힌 컨텍스트
        "recent": {},      # (method, path) -> 마지막 관측 시각 (프록시 중복 제거용)
        "reads": [],       # 윈도우 안의 (ts, ctx_id)
        "profile": {
            "normal_reads": n_reads,
            "normal_reads_on_unseen_ctx": n_unseen,
            "normal_max_gap_ms": max_gap_ms,
            "normal_max_distinct": max_distinct,
            "normal_max_volume": max_volume,
            "normal_fwd_delay_ms": fwd_delay,
            "normal_proc_ops": sorted(proc_ops),
        },
    }


def detect(event, ctx):
    if event.get("iface") not in (None, IFACE):
        return False

    ts = event.get("ts")
    path = event.get("path")
    ctx_id, op = _parse(path)
    if ctx_id is None or ts is None:
        return False

    # 프록시가 방금 그대로 되물은 구간이면 원본을 이미 셌다.
    key = (event.get("method"), path)
    if event.get("src_nf") == "SCP" and ts - ctx["recent"].get(key, -1 << 40) <= ctx["dedupe_ms"]:
        return False
    ctx["recent"][key] = ts

    proc_ops = ctx["proc_ops"]
    if not _is_read(event.get("method"), op, proc_ops):
        if op is not None:
            # 절차가 돌았다 = 이 컨텍스트의 생애주기가 움직였다
            ctx["last_proc"][ctx_id] = ts
            if op == "release":
                ctx["released"].add(ctx_id)
            else:
                ctx["released"].discard(ctx_id)
        return False

    reads = ctx["reads"]
    while reads and ts - reads[0][0] > WINDOW_MS:
        reads.pop(0)
    distinct = len({r[1] for r in reads} | {ctx_id})
    volume = len(reads) + 1
    reads.append((ts, ctx_id))

    proc_ts = ctx["last_proc"].get(ctx_id)

    # (A) 정상이 한 번도 쓰지 않은 오퍼레이션으로 컨텍스트를 읽는다
    if op is not None:
        return True

    # (B) 이미 해제된 컨텍스트를 읽는다
    if ctx_id in ctx["released"]:
        return True

    # (C) 마지막 절차가 stale_ms 보다 오래됐다 = 진행 중인 절차가 없다
    if proc_ts is not None and ts - proc_ts > ctx["stale_ms"]:
        return True

    # (C2) 절차를 한 번도 본 적 없는 컨텍스트를, 그것도 단발이 아니게 읽는다.
    #      모니터가 세션 중간에 붙어 생성을 놓친 경우를 피하려고 단발은 봐준다.
    if proc_ts is None and volume >= 2:
        return True

    # (D) 짧은 시간에 서로 다른 컨텍스트를 훑는다 = 열거
    if distinct >= ctx["enum_distinct"]:
        return True

    # (E) 한 컨텍스트라도 정상 최대 읽기량의 배를 넘겨 퍼올린다 = 읽기 폭주
    if volume >= ctx["flood_reads"]:
        return True

    return False


EVIDENCE = """
N11 에서 신원은 아무것도 가르지 못한다. attack_root 56건의 user_agent 는 AMF 52 / UDM 3 /
SMF 1 이고 src_nf 도 그와 똑같다. 정상 968건은 user_agent 기준 AMF 722 / SMF 246 이다.
공격이 자칭한 이름은 전부 정상에도 있는 이름이다. (스키마에 적힌 src_addr·src_port 는
이 캡처에 아예 없는 필드라 쓸 수 없었다.) 경로 속 sm-context id 도 못 가른다 — 공격은
id 1~8,10,11,12 를 건드리는데 정상은 id 1~37 을 전부 쓴다. 그래서 값이 아니라 '그 요청이
그 순간 세션 생애주기와 맞는가' 를 봤다.

정상 트래픽의 생애주기는 단순하다. 968건 중 962건이 쓰기다 — POST /sm-contexts 생성 173,
modify 448, release 94, n1-n2-messages 192, sm-context-status 54. 세션 내용을 읽는 요청은
전체를 통틀어 7건뿐이고, 프록시 되물음 1건을 빼면 원본은 6건이다. 그 6건은 전부 같은
컨텍스트(id=1)를 향했고 전부 그 컨텍스트의 modify 직후였다 — 직전 절차와의 간격이
602 / 1912 / 3033 / 4223 / 5379 / 6484 ms, 최대 6484ms 다. 어떤 폭의 창을 잡아도
(10s·30s·60s·120s 전부 확인) 읽힌 서로 다른 컨텍스트는 항상 1개, 읽기 총량은 항상 6건
이하였다. release 된 컨텍스트를 읽은 적 0번, 절차를 한 번도 못 본 컨텍스트를 읽은 적
0번, 정상 어휘(modify·release) 밖의 오퍼레이션 0번이다.

attack_root 56건은 전부 읽기다 (GET 34 + POST retrieve 22). 정상 968 / 공격 56 으로 세면.
  (A) 정상 어휘에 없는 오퍼레이션 (retrieve)   공격 22 / 정상 0
  (B) 이미 release 된 컨텍스트를 읽음          공격 14 / 정상 0
  (C) 직전 절차로부터 20초 초과                공격 49 / 정상 0  (정상 최대 6484ms, 3배 여유)
  (C2) 절차를 본 적 없는 컨텍스트를 2건 이상 읽음 공격 0 / 정상 0  (합류 스트림에선 미발화)
  (D) 60초 창에 서로 다른 컨텍스트 3개 이상     공격 52 / 정상 0  (정상 최대 1)
  (E) 60초 창에 읽기 13건 이상                 공격 50 / 정상 0  (정상 최대 6)
합집합 56 / 56, 정상 오탐 0 / 968. 조건들은 서로 크게 겹치므로 홀드아웃에서 하나가
무뎌져도 나머지가 받친다. 예컨대 공격 중 간격이 가장 짧았던 읽기(430ms)는 (C) 를
통과하지만 (D) 에서 폭 11, (E) 에서 양 38 로 걸린다.

문턱은 전부 build 가 정상에서 계산한다 — 절차 어휘 {modify, release}, stale_ms 는 정상
최대 간격의 3배(하한 20초)라 20000, enum_distinct 는 정상 최대 폭 1 + 2 = 3,
flood_reads 는 정상 최대 양 6 의 2배 + 1 = 13, dedupe_ms 는 정상에서 잰 프록시 되물음
최대 지연 3ms 의 2배(하한 50ms)라 50 이다. 특정 id·포트·시각·가입자를 외우지 않으며
ctx id 를 숫자로 가정하지도 않는다.

파생 이벤트 처리를 이번에 고쳤다. 이전 판은 src_nf=='SCP' 를 통째로 버렸는데, 그러면
수집점이 프록시 뒷단만 보는 배치에서는 아무것도 탐지하지 못한다. 지금은 '같은
(method, path) 가 dedupe_ms 안에 비-SCP 발신으로 이미 지나갔을 때만' SCP 발신을
버린다. 정상 968건에서 SCP 발신 427건 전부가 이 규칙으로 원본과 짝지어졌고 (지연
최소 0 / 중앙값 1 / 최대 3ms), 짝 없는 SCP 발신은 0건이었다. 덕분에 원본 없이 프록시
레그만 보이면 그 레그 자체가 판정을 받는다. 실제로 SCP 발신만 남기고 흘려보면
프록시가 되물은 sm-context 읽기 20건 중 14건에 발화하고 정상 SCP 레그 427건에는
0건 발화한다 — 이전 판이라면 같은 조건에서 0건이었다.

검증 (정상 968 + 공격 150 을 ts 순으로 합쳐 스트리밍):
  attack_root  TP 56 / 56,  놓친 것 0
  normal       FP 0 / 968
  precision 1.000  recall 1.000  F1 1.000
attack_derived 94건에는 0건 발화한다.

내성 점검 (stress.py):
  정상을 시각 순으로 반 갈라 한쪽으로 build → 양방향 모두 56/56, FP 0
  정상만 25/50/75% 로 갈라 나머지를 흘림 → FP 0
  공격만 콜드 스타트로 흘림 → 55/56 (이전 판 52/56; (C2) 가 3건을 살렸다)
  ctx id 를 UUID 로 치환 → 56/56, FP 0
  공격 신원을 정상에도 있는 SMF 로 위장 → 56/56, FP 0
  retrieve 를 다른 이름으로 개명 → 56/56, FP 0   (어휘를 build 가 배우므로)
  공격 타임라인 3x / 10x / 30x 확장 → 56 / 55 / 56
  공격이 ctx 1개만 읽음 (13건) → 12/13
  문턱을 stale 8~90초 × distinct 2~6 으로 흔듦 → 전 구간 56/56, FP 0/968

알려진 한계 둘. 첫째, 정상을 무작위로 섞어 인과 순서를 깨면 선행 modify 를 잃은
합법적 읽기 3건이 (C) 에서 오탐이 된다. 시각 순 스트리밍에서는 0 이므로 순서가
보존되는 배포에만 해당한다. 둘째, 공격이 '방금 modify 가 돈 컨텍스트 하나를 정상
읽기량 안에서' 읽으면 원리상 합법 읽기와 구분되지 않는다 — 단일 ctx 시나리오에서
놓치는 1건이 그 경우다.
""".strip()
