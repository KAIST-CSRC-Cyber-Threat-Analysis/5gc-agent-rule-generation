# N11 SM Context 무단 열람 탐지 규칙: 활성 절차 밖의 sm-context 읽기와 컨텍스트 열거를 잡는다.
import re

IFACE = "N11"

# /{service}/v{n}/sm-contexts[/{ref}[/{op}]]
_SMCTX = re.compile(r"^/n[a-z]+-pdusession/v\d+/sm-contexts(?:/([^/?]+)(?:/([^/?]+))?)?$")

# SCP 가 곧바로 되전달한 사본으로 볼 시간 폭
DUP_MS = 100
# 열거 판정을 위한 관찰 창
BURST_MS = 30000


def _parse(event):
    """N11 sm-context 요청이면 (ref, op, key), 아니면 None. ref 가 None 이면 생성 요청이다."""
    if event.get("iface") != IFACE:
        return None
    path = event.get("path")
    if not path:
        return None
    m = _SMCTX.match(path.split("?")[0])
    if not m:
        return None
    ref, op = m.group(1), m.group(2)
    return ref, op, (event.get("method"), op)


def build(train_normal):
    """정상 트래픽에서 연산 어휘·폴링 간격·동시 열람 폭을 뽑아 임계값을 정한다."""
    known = set()      # 정상에서 본 (method, op) 조합
    writes = set()     # 그중 절차를 진행시키는 것 (GET 이 아닌 것)
    for e in train_normal:
        p = _parse(e)
        if p and p[0] is not None:
            known.add(p[2])
            if e.get("method") != "GET":
                writes.add(p[2])

    last_act = {}   # ref -> 마지막 절차 활동 시각
    gaps = []       # 정상 읽기가 직전 활동에서 떨어진 간격
    hist = {}       # src -> 최근 읽기
    max_ids = 1     # 한 발신자가 BURST_MS 안에 읽은 서로 다른 ref 최대 수

    for e in sorted(train_normal, key=lambda x: (x.get("ts") or 0)):
        p = _parse(e)
        if not p or p[0] is None:
            continue
        ref, _, key = p
        ts = e.get("ts")
        if key in writes:
            last_act[ref] = ts
            continue

        prev = last_act.get(ref)
        if prev is not None:
            gaps.append(ts - prev)
            last_act[ref] = ts   # 정당한 폴링은 활성 창을 이어 준다

        src = e.get("src_nf")
        h = [x for x in hist.get(src, []) if ts - x[0] <= BURST_MS]
        h.append((ts, ref))
        hist[src] = h
        max_ids = max(max_ids, len({x[1] for x in h}))

    return {
        "known": known,
        "writes": writes,
        # 정상 폴링 최대 간격의 6배, 최소 12초를 활성 창으로 본다.
        "fresh_ms": max(12000, 6 * max(gaps, default=0)),
        # 정상이 동시에 훑은 ref 수보다 4 이상 많으면 열거로 본다.
        "burst_ids": max(5, max_ids + 4),
        "last_act": {},
        "reads": {},
        "recent": {},   # (method, path) -> ts, SCP 중복 사본 판별용
    }


def detect(event, ctx):
    p = _parse(event)
    if not p or p[0] is None:
        return False
    ref, _, key = p
    ts = event.get("ts")

    # 절차를 진행시키는 연산은 그 컨텍스트의 활성 창을 새로 연다.
    if key in ctx["writes"]:
        ctx["last_act"][ref] = ts
        return False

    rec = ctx["recent"]
    if len(rec) > 4096:
        rec = ctx["recent"] = {k: v for k, v in rec.items() if ts - v <= DUP_MS}
    rkey = (event.get("method"), event.get("path"))
    prev_seen = rec.get(rkey)
    rec[rkey] = ts

    # SCP 가 방금 본 요청을 그대로 되전달한 사본이면 원 요청 쪽에서 이미 판정했다.
    if event.get("src_nf") == "SCP" and prev_seen is not None and ts - prev_seen <= DUP_MS:
        return False

    hit = False

    # (1) 정상 트래픽에 한 번도 없던 sm-context 연산
    if key not in ctx["known"]:
        hit = True

    # (2) 이 컨텍스트에 진행 중인 절차가 없다
    prev = ctx["last_act"].get(ref)
    if prev is None or (ts - prev) > ctx["fresh_ms"]:
        hit = True

    # (3) 한 발신자가 짧은 시간에 여러 컨텍스트를 훑는다
    src = event.get("src_nf")
    h = [x for x in ctx["reads"].get(src, []) if ts - x[0] <= BURST_MS]
    others = {x[1] for x in h if x[1] != ref}
    h.append((ts, ref))
    ctx["reads"][src] = h
    if len(others) + 1 >= ctx["burst_ids"]:
        hit = True

    # 정당하다고 본 폴링만 그 컨텍스트의 활성 창을 이어 준다.
    if not hit and prev is not None:
        ctx["last_act"][ref] = ts
    return hit


EVIDENCE = """N11 학습 데이터에서 공격 루트 56건은 전부 SM Context 읽기다.
GET /nsmf-pdusession/v1/sm-contexts/{ref} 34건, POST .../{ref}/retrieve 22건.
정상 968건에는 읽기가 7건뿐이고, 그중 1건은 SCP 가 0~1ms 뒤에 되전달한 사본이라
원 요청은 6건이다. 전부 GET, 전부 같은 컨텍스트(ref=1), 5.64초 안에 몰려 있다.

식별자는 조건에 쓰지 않았다. 확인해 보니 쓸 수가 없다.
- 공격 루트의 src_nf 는 AMF 52·UDM 3·SMF 1 이고 user_agent 값도 같다.
  정상의 user_agent 는 AMF 722·SMF 246 이라 둘은 겹친다.
- 공격이 읽은 ref 11종(1~12)은 정상이 쓰는 ref 37종 안에 전부 들어 있다.
- 경로 문자열도 정상 GET 7건과 공격 GET 34건이 같은 모양이다.
그래서 관계 세 가지만 본다.

(1) 정상에 없던 sm-context 연산. build 가 정상 968건에서 뽑은 (method, op) 어휘는
    (POST, modify) 448 · (POST, release) 94 · (GET, 없음) 7 뿐이다. 생성 요청
    POST /sm-contexts 173건은 ref 가 없어 어휘에서 제외했다. POST .../retrieve 는
    정상 0/968, 공격 루트 22/56 이다.

(2) 활성 절차 밖의 읽기. 컨텍스트별 마지막 modify/release 시각을 기억하고, 정당하다고
    판정한 폴링만 그 창을 이어 준다. 정상 폴링은 modify 사이에 끼어 있다
    (ref=1: modify 248740 → GET 5회 → modify 255485·255489·255690 → GET 256292).
    이 방식으로 잰 정상 읽기 6건의 직전 활동까지 간격은
    602·1105·1121·1156·1190·1911 ms 로 최대 1911ms 다. 임계값은 그 6배(11466ms)와
    12초 중 큰 값인 12초다. 공격 루트는 50/56 이 걸리고 실제 간격은 8.7초에서
    66000초까지다. 정상은 0/6 이다. 임계값을 7.6초~30초 어디에 놓아도 학습 데이터
    결과는 루트 56/56·정상 0건으로 같다(스윕으로 확인).
    정상에는 절차 기록이 전혀 없는 ref 를 읽은 사례가 0/6 이므로, 기록 없는 ref
    읽기도 절차 밖으로 본다.

(3) 열거 버스트. 정상에서 한 발신자가 읽은 서로 다른 ref 수는 5·10·20·30초 어느
    창으로 재도 최대 1개다(AMF 1, SCP 1). 임계값은 그보다 4 많은 5개로 잡았다.
    공격은 30.5~33.4초 구간에서 ref 1·2·3·4·5·6·7·8·10·11 을 차례로 훑어 30초 창
    최대 11개까지 올라가고 36/56 이 여기 걸린다. 정상은 0/6 이다.

세 조건을 OR 로 묶고 정상 968건 + 공격 150건을 시각순으로 합쳐 돌린 결과:
공격 루트 56/56 탐지, 정상 오탐 0/968, 공격 파생 94건도 0건 발화.
단독 기여는 (2) 12건, (3) 3건이고 (1) 단독은 0건이다. 세 조건 모두 필요하다.
정상만 흘려도 오탐 0건이다.
SCP 가 100ms 안에 되전달한 동일 (method, path) 사본은 원 요청에서 이미 판정했으므로
억제한다(관측된 되전달 지연은 0~1ms). 이것이 정상 GET 7건 중 SCP 사본 1건의 오탐을
막는다.

값이 아니라 관계를 봤는지 확인하려고 학습 데이터를 흔들어 봤다(stress.py).
- 공격 블록을 -120초~+600초로 옮긴 12개 배치 중 10개가 F1 1.000 이다.
- 정상 폴링을 4배 느리게 해도, 한 컨텍스트를 60회 폴링해도, 폴링 간격을 10초로
  늘려도, 서로 다른 ref 4개를 동시에 폴링해도 오탐 0건이다.
알려진 한계는 두 가지다. 정상 폴링 에피소드가 공격 열거 구간 안에 겹쳐 들어오면
(3)이 그 폴링까지 같이 문다. 발신자가 SCP 뒤에 숨어 있어 스트림에 구분할 필드가
없기 때문이다. 그리고 한 NF 가 서로 다른 ref 6개 이상을 동시에 폴링하는 트래픽이
정상이라면 (3)의 임계값 5를 넘는다. 관측된 정상 최대치는 1개다.

임계값은 상수가 아니라 build 가 정상 트래픽에서 계산한다(활성 창 = 정상 최대 폴링
간격의 6배와 12초 중 큰 값, 열거 폭 = 정상 최대 동시 ref 수 + 4 와 5 중 큰 값,
연산 어휘 = 정상에서 관측된 조합). 특정 ref·가입자·포트·시각을 기억하는 조건은 없다."""
