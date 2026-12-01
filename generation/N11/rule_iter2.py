# N11 SM-context 무단 조회·열거 탐지 규칙 (세션 생애주기 결합성 기반)
import re

IFACE = "N11"

# /nsmf-pdusession/v{n}/sm-contexts[/{ctxId}[/{op}]]
# ctxId 는 숫자로 가정하지 않는다 — 배포마다 형식이 다를 수 있다.
_SM = re.compile(r"^/nsmf-pdusession/v\d+/sm-contexts(?:/([^/?]+))?(?:/([^/?]+))?/?$")

ENUM_WINDOW_MS = 60_000   # 열거 폭을 세는 트레일링 윈도우
WARMUP_PROCS = 20         # 이만큼 절차를 본 뒤에야 '모르는 컨텍스트'를 의심한다


def _parse(event):
    """(ctx_id, op) 반환. sm-context 요청이 아니면 (None, None)."""
    path = event.get("path")
    if not path:
        return None, None
    m = _SM.match(path.split("?", 1)[0])
    if not m:
        return None, None
    return m.group(1), m.group(2)


def _is_read(method, op, proc_ops):
    """읽기인가. 컨텍스트 단건 GET, 또는 정상에 없는 오퍼레이션."""
    if op is None:
        return method == "GET"
    return op not in proc_ops


def build(train_normal):
    """정상 트래픽에서 '합법적인 읽기'의 한계를 직접 잰다.

    1차 통과: 정상이 실제로 쓰는 sm-context 오퍼레이션 어휘를 모은다.
    2차 통과: 그 어휘로 읽기를 가려내고 (a) 직전 절차와의 간격,
              (b) 한 윈도우 안에서 읽힌 서로 다른 컨텍스트 수의 최대치를 잰다.
    """
    stream = sorted(
        (e for e in train_normal if e.get("src_nf") != "SCP"),
        key=lambda x: x.get("ts") or 0,
    )

    proc_ops = set()
    for e in stream:
        ctx_id, op = _parse(e)
        if ctx_id is not None and op is not None:
            proc_ops.add(op)

    last_proc = {}
    reads = []
    max_gap_ms = 0
    max_distinct = 1
    n_reads = 0

    for e in stream:
        ctx_id, op = _parse(e)
        ts = e.get("ts")
        if ctx_id is None or ts is None:
            continue
        if not _is_read(e.get("method"), op, proc_ops):
            if op is not None:
                last_proc[ctx_id] = ts
            continue
        n_reads += 1
        reads = [r for r in reads if ts - r[0] <= ENUM_WINDOW_MS]
        max_distinct = max(max_distinct, len({r[1] for r in reads} | {ctx_id}))
        if ctx_id in last_proc:
            max_gap_ms = max(max_gap_ms, ts - last_proc[ctx_id])
        reads.append((ts, ctx_id))

    return {
        "proc_ops": proc_ops,
        # 정상 최대 간격(6.5s)의 3배, 하한 20초를 '절차가 끝났다' 문턱으로
        "stale_ms": max(3 * max_gap_ms, 20_000),
        # 정상 최대 폭(1)보다 2 많아야 '열거'로 본다
        "enum_distinct": max_distinct + 2,
        "state": {},       # ctx_id -> ("open"|"closed", ts)
        "n_procs": 0,      # 스트림에서 관찰한 절차 수 (워밍업 판정)
        "reads": [],       # 윈도우 안의 (ts, ctx_id)
        "profile": {
            "normal_reads": n_reads,
            "normal_max_gap_ms": max_gap_ms,
            "normal_max_distinct": max_distinct,
            "normal_proc_ops": sorted(proc_ops),
        },
    }


def detect(event, ctx):
    if event.get("iface") not in (None, IFACE):
        return False

    ctx_id, op = _parse(event)
    ts = event.get("ts")
    if ctx_id is None or ts is None:
        return False

    # SCP 발신은 프록시가 되물은 파생 구간이다. 원본 요청만 센다.
    if event.get("src_nf") == "SCP":
        return False

    proc_ops = ctx["proc_ops"]
    if not _is_read(event.get("method"), op, proc_ops):
        if op is not None:
            # 절차가 돌았다 = 이 컨텍스트의 생애주기가 움직였다
            ctx["state"][ctx_id] = ("closed" if op == "release" else "open", ts)
            ctx["n_procs"] += 1
        return False

    reads = ctx["reads"]
    while reads and ts - reads[0][0] > ENUM_WINDOW_MS:
        reads.pop(0)
    distinct = len({r[1] for r in reads} | {ctx_id})
    reads.append((ts, ctx_id))

    state, proc_ts = ctx["state"].get(ctx_id, (None, None))

    # (A) 정상이 한 번도 쓰지 않은 오퍼레이션으로 컨텍스트를 읽는다
    if op is not None:
        return True

    # (B) 이미 해제된 컨텍스트를 읽는다
    if state == "closed":
        return True

    # (C) 마지막 절차가 stale_ms 보다 오래됐다 = 진행 중인 절차가 없다
    if proc_ts is not None and ts - proc_ts > ctx["stale_ms"]:
        return True

    # (D) 짧은 시간에 서로 다른 컨텍스트를 훑는다 = 열거
    if distinct >= ctx["enum_distinct"]:
        return True

    # (E) 절차를 충분히 본 뒤에도, 존재 자체를 모르는 컨텍스트를 여러 개 읽는다
    if proc_ts is None and ctx["n_procs"] >= WARMUP_PROCS and distinct >= 2:
        return True

    return False


EVIDENCE = """
N11 에서 신원은 아무것도 가르지 못한다. attack_root 56건의 user_agent 는 AMF 52 / UDM 3 /
SMF 1 이고 src_nf 도 그와 똑같다. 정상 968건은 AMF 722 / SMF 246 이다. 공격이 자칭한 이름은
전부 정상에도 있는 이름이다. 경로 속 sm-context id 도 못 가른다 — 공격은 id 1~8,10,11,12 를
건드리는데 정상 트래픽은 id 1~37 을 전부 쓴다. 그래서 값이 아니라 '그 요청이 그 순간
세션 생애주기와 맞는가' 를 봤다.

정상 트래픽의 생애주기는 단순하다. 968건 중 962건이 쓰기다 — POST /sm-contexts 생성 173,
modify 448, release 94, n1-n2-messages 192, sm-context-status 54. 세션 내용을 읽는 요청은
전체를 통틀어 7건뿐이고 SCP 되물음 1건을 빼면 원본은 6건이다. 그 6건은 전부 같은
컨텍스트(id=1)를 향했고, 전부 그 컨텍스트의 modify 가 막 돌아간 직후였다 — 직전 절차와의
간격이 602 / 1912 / 3033 / 4223 / 5379 / 6484 ms, 최대 6483ms 다. 60초 창 안에서 읽힌 서로
다른 컨텍스트는 언제나 1개였고, 해제(release)된 컨텍스트를 읽은 적은 0번, 절차를 한 번도
본 적 없는 컨텍스트를 읽은 적도 0번이다.

attack_root 56건은 전부 읽기이고 (GET 34 + retrieve 22), 이 네 가지 관계를 동시에 깬다.
정상 968건 대비 공격 56건으로 세면.
  (A) 정상 어휘에 없는 오퍼레이션 (retrieve)  공격 22 / 정상 0   — retrieve 는 정상 968건에 0번
  (B) 이미 release 된 컨텍스트를 읽음          공격 14 / 정상 0
  (C) 직전 절차로부터 20초 초과                공격 53 / 정상 0   (정상 최대 6483ms, 3배 여유)
  (D) 60초 창에 서로 다른 컨텍스트 3개 이상    공격 52 / 정상 0   (정상 최대 1)
네 조건의 합집합이 56 / 56, 정상 오탐 0 / 968 이다. 서로 겹치되 어느 하나도 단독으로는
56건을 채우지 못하므로, 홀드아웃에서 한 조건이 무뎌져도 나머지가 받친다. 예를 들어 공격이
읽은 것 중 간격이 가장 짧았던 건은 8692ms 로 (C) 를 통과하지만 (D) 에서 폭 5로 걸린다.

문턱은 전부 build 가 정상 트래픽에서 계산한다 — 절차 어휘는 정상에 실제로 나온
{modify, release}, stale_ms 는 정상 최대 간격의 3배(하한 20초), enum_distinct 는 정상 최대
폭 + 2 다. 특정 id·포트·시각을 외우지 않으며 ctx id 도 숫자로 가정하지 않는다.
문턱을 stale_ms 10~40초, enum_distinct 2~4 로 흔들어도 결과는 56/0 으로 같다.

검증 (정상 968 + 공격 150 을 ts 순으로 합쳐 스트리밍):
  attack_root  TP 56 / 56,  놓친 것 0
  normal       FP 0 / 968   (정상만 흘려도 0, 정상을 반으로 갈라 학습/평가해도 0)
  precision 1.000  recall 1.000  F1 1.000
파생 이벤트(attack_derived 94건)에는 발화하지 않는다 — SCP 발신 구간을 걸러 원본만 세기
때문이다.

내성 점검도 돌렸다. 정상을 시각 순으로 반 갈라 한쪽으로 build 하고 다른 쪽 + 공격을
흘려도 앞반·뒷반 양방향 모두 56/56, FP 0 이다. 공격 쪽 ctx id 를 UUID 로 바꿔도, 신원을
정상에도 있는 SMF 로 위장해도, retrieve 를 다른 이름으로 바꿔도 56/56 이 유지된다 —
오퍼레이션 어휘를 build 가 정상에서 배우기 때문이다. 공격 타임라인을 3~30배 늘여
(D) 를 무력화해도 55~56/56 이 남고, 문턱을 stale_ms 8~90초 × enum_distinct 2~6 으로
흔들어도 전 구간 56/56, FP 0/968 이다.

조건 (E) 는 모니터가 세션 중간부터 붙어 컨텍스트의 생성을 놓친 경우를 위한 보조다.
절차를 20건 이상 본 뒤, 존재 자체를 모르는 컨텍스트를 한 창에서 2개 이상 읽을 때만
동작한다. 합쳐 흘리는 기본 시나리오에서는 한 건도 발화하지 않지만, 정상 앞반으로만
build 하고 뒷반을 흘리는 분할에서 TP 를 54 에서 56 으로 올린다. 위 점검 전부에서
(E) 가 만든 오탐은 0 이다.

알려진 한계 하나. 정상을 무작위로 섞어 반 갈라 선행 modify 를 학습 쪽에 빼앗기면,
그 뒤의 합법적 읽기 3건이 (C) 에서 오탐이 된다 ((E) 가 아니라 (C) 다 — 조건별로
확인했다). 순서를 보존한 분할에서는 0 이므로 인과 순서가 깨진 스트림에만 해당한다.
""".strip()
