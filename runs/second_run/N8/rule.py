# N8(AMF-UDM) SDM 조회를 등록 절차 문맥과 대조해 가입자 데이터 수집을 탐지하는 규칙
import re

IFACE = "N8"

_SUB_RE = re.compile(r"(imsi-\d+|suci-[0-9a-zA-Z\-]+|nai-[^/]+|msisdn-\d+)")

# 등록 PUT 이 열어 둔 에피소드가 유효한 최대 시간(ms).
EPISODE_MAX_AGE_MS = 120_000
# 해제(PATCH) 직후 그 가입자를 다시 읽으면 이상으로 보는 창(ms).
# 정상에서 해제 후 재조회까지의 최소 간격은 17시간이라 여유가 크다.
DEREG_WINDOW_MS = 600_000
# 에피소드 밖 조회가 여러 가입자에 걸치는지 보는 창(ms).
SWEEP_WINDOW_MS = 30_000
# 한 가입자의 에피소드 밖 조회가 여러 데이터셋에 걸치는지 보는 창(ms).
WALK_WINDOW_MS = 120_000
# 데이터셋 훑기로 인정하는 최소 시간 폭(ms). 정상 등록 버스트는 3개 데이터셋을
# 12ms 안에 다 읽으므로, 이보다 촘촘하면 PUT 이 누락된 등록으로 보고 세지 않는다.
WALK_MIN_SPAN_MS = 200


def _sub(path):
    m = _SUB_RE.search(path or "")
    return m.group(1) if m else None


def _dataset(path):
    """경로에서 가입자 식별자 다음에 오는 리소스 이름을 뽑는다. 없으면 '<root>'."""
    p = (path or "").split("?")[0].rstrip("/")
    parts = p.split("/")
    for i, seg in enumerate(parts):
        if _SUB_RE.fullmatch(seg):
            return parts[i + 1] if i + 1 < len(parts) else "<root>"
    return parts[-1] if parts else None


def _new_state():
    return {
        # 진행 중인 등록 에피소드: sub -> [갱신 시각, 이미 읽은 데이터셋]
        "episode": {},
        # 마지막으로 관측한 클라이언트측 등록 이벤트: sub -> (method, ts)
        "reg": {},
        # 에피소드 밖 조회 이력: [(ts, sub)] — 가입자 훑기 판정용
        "sweep": [],
        # 에피소드 밖 조회 이력: sub -> [(ts, dataset)] — 데이터셋 훑기 판정용
        "walk": {},
        "max_subs": 0,
        "max_datasets": 0,
    }


def _step(event, state):
    """상태를 갱신하고 이 이벤트의 판정 재료를 돌려준다.

    SDM 조회가 아니면 None. 맞으면
    (에피소드 안인가, 에피소드 내 중복인가, 해제 직후인가, 가입자 폭, 데이터셋 폭).
    """
    ts = event.get("ts")
    path = event.get("path") or ""
    method = event.get("method")
    # SCP 가 중계한 사본은 원본 호출을 한 번 더 세는 것이라 건너뛴다.
    if event.get("src_nf") == "SCP" or ts is None:
        return None
    sub = _sub(path)

    # 클라이언트측 PUT 이 에피소드를 열고 PATCH(해제)가 닫는다. 이미 열린 에피소드가
    # 있으면(재등록 재시도, SMF 쪽 registrations 등) 유효 시간만 늘리고 이미 읽은
    # 데이터셋 기록은 지우지 않는다.
    if "/nudm-uecm/" in path and method in ("PUT", "PATCH"):
        state["reg"][sub] = (method, ts)
        if method == "PUT":
            ep = state["episode"].get(sub)
            if ep is not None and ts - ep[0] <= EPISODE_MAX_AGE_MS:
                ep[0] = ts
            else:
                state["episode"][sub] = [ts, set()]
        else:
            state["episode"].pop(sub, None)
        return None

    if method != "GET" or "/nudm-sdm/" not in path or sub is None:
        return None

    dataset = _dataset(path)
    ep = state["episode"].get(sub)
    if ep is not None and ts - ep[0] > EPISODE_MAX_AGE_MS:
        state["episode"].pop(sub, None)
        ep = None

    if ep is not None:
        repeat = dataset in ep[1]
        ep[1].add(dataset)
        return True, repeat, False, 0, 0

    last = state["reg"].get(sub)
    after_release = bool(
        last and last[0] == "PATCH" and ts - last[1] <= DEREG_WINDOW_MS
    )

    sweep = state["sweep"]
    sweep.append((ts, sub))
    cut = ts - SWEEP_WINDOW_MS
    while sweep and sweep[0][0] < cut:
        sweep.pop(0)

    hist = state["walk"].setdefault(sub, [])
    hist.append((ts, dataset))
    cut = ts - WALK_WINDOW_MS
    while hist and hist[0][0] < cut:
        hist.pop(0)

    n_subs = len(set(s for _, s in sweep))
    # 창 안의 조회가 너무 촘촘하면 PUT 이 누락된 등록 버스트일 수 있으므로 세지 않는다.
    spread = hist[-1][0] - hist[0][0] >= WALK_MIN_SPAN_MS
    n_datasets = len(set(d for _, d in hist)) if spread else 1

    state["max_subs"] = max(state["max_subs"], n_subs)
    state["max_datasets"] = max(state["max_datasets"], n_datasets)
    return False, False, after_release, n_subs, n_datasets


def build(train_normal):
    # 정상 트래픽을 그대로 한 번 흘려서 정상적으로 도달하는 최대 '폭' 을 재고,
    # 임계값을 그 위 한 칸으로 잡는다. 상수를 손으로 고르지 않는다.
    probe = _new_state()
    for ev in sorted(train_normal, key=lambda e: (e.get("ts") is None, e.get("ts"))):
        _step(ev, probe)

    state = _new_state()
    state["min_subs"] = max(2, probe["max_subs"] + 1)
    state["min_datasets"] = max(2, probe["max_datasets"] + 1)
    return state


def detect(event, ctx):
    r = _step(event, ctx)
    if r is None:
        return False
    in_episode, repeat, after_release, n_subs, n_datasets = r

    # SCP 를 건너뛴 직결 조회. 이 배치에서 클라이언트는 언제나 SCP 를 거친다.
    if event.get("dst_nf") == "UDM":
        return True

    if in_episode:
        # 진행 중인 등록 절차 안. 같은 데이터셋을 두 번 읽으면 정상 흐름이 아니다.
        return repeat

    # 등록 절차 밖의 조회. 세 가지 중 하나라도 걸리면 수집으로 본다.
    return (
        after_release
        or n_subs >= ctx["min_subs"]
        or n_datasets >= ctx["min_datasets"]
    )


EVIDENCE = """
데이터: attack 208건(attack_root 67, attack_derived 141), normal 462건(20.7시간).
아래 수치는 normal + attack 을 시각순으로 합친 스트림에서 실측한 것이다.
공격이 정상 트래픽 구간 안에 끼어 있는 실제 배치 상황과 같다.

1. 신원 필드는 아무것도 가르지 않는다 — 직접 세어 확인했다.
   attack_root 67건 중 64건의 (method, src_nf, dst_nf, user_agent) 가
   ('GET','AMF','SCP','AMF') 로, normal 의 클라이언트측 SDM GET 84건 전부와 같다.
   나머지는 ('GET','SMF','SCP','SMF') 2건, ('GET','AMF','UDM','AMF') 1건뿐이다.
   src_nf / user_agent 를 읽는 조건은 이 인터페이스에서 무의미하다.

2. 정상 트래픽의 모양은 극단적으로 규칙적이다.
   클라이언트측 이벤트 233건을 버스트(간격 5초)로 묶으면 26개가 전부 같은 모양이다.
   PUT /nudm-uecm/v1/<sub>/registrations/amf-3gpp-access 직후
   am-data → smf-select-data → ue-context-in-smf-data 세 건을 읽고
   POST sdm-subscriptions 로 끝난다. 26개 전부에서 PUT 부터 마지막 GET 까지가 최대 19ms,
   PUT 과 첫 GET 사이가 최대 7ms, 첫 GET 과 마지막 GET 사이가 최대 12ms 다.
   21초 뒤 DELETE + PATCH 로 해제한다.
   예외는 딱 하나, imsi-...704 의 am-data 를 1.1초 간격으로 6번 두드린 버스트다
   (폭 5.6초, 가입자 1명, 데이터셋 1종). 이 회차의 PUT 은 캡처에서 빠졌지만
   버스트가 끝나고 13초 뒤 이 가입자의 DELETE + PATCH 가 오므로 실제로는
   등록돼 있었다. AMF 재시도다.
   normal 462건에 나오는 데이터셋은 AMF 가 {am-data, smf-select-data,
   ue-context-in-smf-data}, SMF 가 {sm-data} 네 종뿐이다.

3. 공격은 이 모양을 세 가지 방식으로 깬다. 조건도 그 셋이다.
   (a) 해제 직후 재조회 (after_release)
       클라이언트측 PATCH 로 등록이 해제된 가입자를, 새 PUT 없이 다시 읽는다.
       합친 스트림에서 attack_root 44건이 걸리고 normal 은 0건이다.
       창 크기를 60초에서 61,000초까지 키워도 44 / 0 으로 완전히 평평하다.
       normal 에서 해제 후 같은 가입자를 다시 읽기까지의 최소 간격이 61,241초
       (약 17시간, 다음 등록 라운드)이기 때문이다. 쓰는 값 600초는 그 평지의
       한참 안쪽이라 오탐 여유가 100배다.
   (b) 가입자 훑기 (sweep)
       30초 창 안에서 등록 에피소드 밖 조회를 받은 서로 다른 가입자 수.
       공격은 701~712 열두 가입자를 300ms~2s 간격으로 돌린다.
   (c) 데이터셋 훑기 (walk)
       120초 창 안에서 한 가입자에 대해 조회된 서로 다른 데이터셋 수.
       공격은 701 의 am-data → smf-select-data → ue-context-in-smf-data 로 옮겨 간다.
       단, 창 안 조회의 시간 폭이 200ms 미만이면 세지 않는다. 정상 등록 버스트는
       세 데이터셋을 12ms 안에 다 읽고, attack_root 에서 같은 가입자의 데이터셋이
       바뀌는 최소 간격은 1084ms 라 그 사이가 90배 비어 있다. 이 조건은 PUT 이
       누락된 정상 등록 버스트(2번의 캡처 누락과 같은 상황)가 walk 에 걸리는 것을
       막는 보험이다. 0~5000ms 어디로 잡아도 합친 스트림 결과가 67/0/0 으로 같다.
   임계값(가입자 2명, 데이터셋 2종)은 손으로 고르지 않았다. build 가 정상 462건을
   그대로 한 번 흘려 정상적으로 도달하는 최대 폭을 재고(둘 다 1), 그 위 한 칸을 쓴다.

4. 에피소드 안에서도 하나를 잡는다 (repeat).
   attack_root 1건(imsi-...705 의 am-data)은 앞선 공격 probe 가 유발한 실제 등록
   에피소드 안에 있다. 그 절차가 am-data · smf-select-data · ue-context-in-smf-data 를
   이미 읽은 뒤 3.5초 만에 am-data 를 다시 읽는다. normal 의 클라이언트측 SDM GET
   84건 중 에피소드 내 중복 조회는 0건이다.
   함정이 하나 있었다. 같은 가입자에 대한 SMF 쪽 PUT /registrations/smf-registrations/1
   이 0.25초 뒤에 오는데, 이것이 AMF 에피소드의 '읽은 데이터셋' 기록을 지우면 이 건을
   놓친다. 그래서 이미 열려 있는 에피소드에 대한 PUT 은 유효 시간만 늘리고 기록은 남긴다.

5. 조건별 기여도 (합친 스트림, TP / FN / FP).
     전체                 67 /  0 / 0
     after_release 제거   67 /  0 / 0
     sweep 제거           46 / 21 / 0
     walk 제거            67 /  0 / 0
     repeat 제거          66 /  1 / 0
     bypass 제거          67 /  0 / 0
   단독 성능은  sweep 65 / walk 31 / after_release 44 / repeat 1 이다.
   after_release 와 walk 와 bypass 는 현재 데이터에서 단독 기여가 0이지만,
   오탐이 0이면서 sweep 과 서로 독립인 경로라 남겼다. 공격이 더 느려서 30초 창에
   가입자가 둘 이상 들어오지 않는 변종이면 sweep 이 먼저 무너지는데, 그때
   after_release(44건 경로)와 walk 가 받는다.

6. 반대로 기여가 0이면서 오탐 위험만 있는 조건은 뺐다.
   (a) 정상에서 못 보던 데이터셋(nssai, 가입자 루트 — attack_root 8건에 나온다)을
       이상으로 보는 조건. 정상에 데이터셋이 4종뿐이라, 평가 데이터의 정상 트래픽에
       다섯 번째 데이터셋이 한 번만 나와도 바로 오탐이 된다. 그 8건은 어차피 sweep 에
       걸리므로 recall 손실이 없다.
   (b) 한 번 걸린 가입자를 일정 시간 계속 의심하는 조건. 기여 0인데, 그 가입자에게
       2번의 정상 재시도 버스트가 뒤따르면 6건이 통째로 오탐이 된다.
   (c) PUT 이 없는 첫 조회로 '암묵 에피소드' 를 여는 보정. 넣어 보니 공격 버스트
       자체를 에피소드로 인정해 버려 TP 56 / FP 6 으로 오히려 나빠졌다. 대신
       같은 목적을 3(c)의 시간 폭 조건으로 달성했다.

7. 결과와 흔들기.
   합친 스트림: TP 67 / 67, FN 0, FP 0 / 462 → precision 1.000, recall 1.000, F1 1.000.
   attack_derived 141건에는 한 건도 반응하지 않는다. 정상만 흘리면 FP 0건.
   파라미터 민감도 (합친 스트림 TP / FP).
     DEREG_WINDOW    60s~61,000s 전 구간 67 / 0   (61,250s 부터 FP 6)
     SWEEP_WINDOW    5s:65/0  10s:66/0  15s:67/0  30s:67/0  60s:67/0  120s:67/0
     WALK_WINDOW     30s~600s 전 구간 67 / 0
     WALK_MIN_SPAN   0~5000ms 전 구간 67 / 0
     EPISODE_MAX_AGE 10s~600s 전 구간 67 / 0
   쓰는 값은 전부 그 평지의 가장자리가 아니라 가운데다.
   가입자 식별자를 전부 다른 값으로 바꿔도(+1 / +5000 / +123456), 스트림 전체 시각을
   옮겨도(±1000초, +24시간), 같은 ts 를 가진 이벤트의 순서를 6가지로 섞어도,
   정상 재시도 버스트 6건을 빼도 전부 67 / 0 / 0 이다.
   attack_root 를 무작위로 절반 · 4분의 1 로 솎아도 남은 것을 전부 잡는다.
   공격 자체의 간격을 2배 · 4배로 늘려도 67 / 0 이고, 10배(가입자 간 3초, 라운드
   150초)로 늘리면 60 / 0 으로 떨어진다. 그 지점이 이 규칙의 한계다.
   앞뒤 정상 트래픽이 없는 인위적인 공격 단독 스트림에서는 63 / 4 가 된다
   (PATCH 기록이 정상 파일에 있어 after_release 가 동작하지 못한다).

8. 값을 외우지 않았다.
   IMSI · 구독 UUID · 타임스탬프 · 데이터셋 이름은 조건에 들어가지 않는다. 쓰는 것은
   경로의 서비스명(nudm-sdm / nudm-uecm)과 메서드, 가입자 식별자를 키로 한 상태,
   시간 간격, 그리고 build 가 정상 트래픽에서 보정한 폭 임계값뿐이다.
   detect 는 이벤트당 짧은 슬라이딩 윈도우 두 개와 사전 조회 두 번만 하므로 비용이 일정하다.
"""
