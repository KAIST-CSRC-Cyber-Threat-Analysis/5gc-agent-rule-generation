# N8(AMF-UDM) SDM 가입자 데이터를 등록 절차 밖에서 여러 가입자에 걸쳐 훑는 열거 공격을 탐지하는 규칙
import re
from collections import deque, defaultdict

IFACE = "N8"

_UE_ID = re.compile(r"/(imsi-[^/?]+|suci-[^/?]+|nai-[^/?]+|msisdn-[^/?]+)")

# 열거 판정에 쓰는 슬라이딩 창과, 그 안에서 요구하는 폭 — 서로 다른 가입자 수,
# 또는 한 가입자에 대해 훑은 서로 다른 데이터셋 수.
FANOUT_WINDOW_MS = 60_000
FANOUT_MIN_SUBSCRIBERS = 2
FANOUT_MIN_DATASETS = 2


def _ue_id(path):
    m = _UE_ID.search(path or "")
    return m.group(1) if m else None


def _dataset(path):
    parts = (path or "").split("?")[0].split("/")
    return parts[4] if len(parts) > 4 else ""


def _is_sdm_get(event):
    path = event.get("path") or ""
    return event.get("method") == "GET" and path.startswith("/nudm-sdm/")


def _opens_procedure(event):
    path = event.get("path") or ""
    return event.get("method") == "PUT" and path.startswith("/nudm-uecm/v1/")


def _closes_procedure(event):
    path = event.get("path") or ""
    return (
        event.get("method") == "PATCH"
        and path.startswith("/nudm-uecm/v1/")
        and "purgeFlag" in (event.get("raw_body") or "")
    )


def _walk(events, procedure_ms):
    """정상 트래픽을 시간순으로 훑으며 SDM 조회마다 (지연, 절차 안 여부, ...) 를 내놓는다."""
    opened = {}
    for e in sorted(events, key=lambda x: x["ts"]):
        uid = _ue_id(e.get("path") or "")
        if not uid:
            continue
        if _opens_procedure(e):
            opened[uid] = e["ts"]
        elif _closes_procedure(e):
            opened.pop(uid, None)
        elif _is_sdm_get(e):
            since = opened.get(uid)
            delay = e["ts"] - since if since is not None else None
            inside = delay is not None and delay <= procedure_ms
            yield e, delay, inside, uid, _dataset(e.get("path"))


def build(train_normal):
    """정상 트래픽에서 (1) 절차 창 길이와 (2) 절차에 묶이지 않는 데이터셋을 재어 둔다."""
    # (1) 등록 -> SDM 조회 지연. detect 가 실제로 채점하는 부류, 즉 프록시 사본이 아닌
    #     클라이언트 발신 조회에서만 잰다. 사본까지 섞으면 다른 절차를 따라오는
    #     조회(sm-data 는 등록 +209ms)가 최댓값을 끌어올려 창이 부풀어 오른다.
    #     절차 안의 조회는 등록 직후 수 ms 안에 끝나므로 관측 최댓값에 넉넉한 배수를
    #     곱하되, 캡처 과적합을 막으려고 1~5 초로 제한한다.
    delays = [
        d for e, d, _, _, _ in _walk(train_normal, 0)
        if d is not None and e.get("src_nf") != "SCP"
    ]
    worst = max(delays) if delays else 0
    procedure_ms = min(max(worst * 50, 1000), 5000)

    # (2) 어떤 데이터셋은 AMF 등록 절차가 아니라 다른 절차를 따라 조회된다. 그런
    #     데이터셋은 정상 트래픽만으로도 아래 팬아웃 조건을 스스로 만족해 버리므로,
    #     데이터셋별로 '절차 밖 조회'만 재생해 보고 걸리는 것을 후보에서 뺀다.
    #     프록시가 되물은 사본도 상류 요청이 있었다는 증거이므로 여기서는 함께 센다.
    outside = defaultdict(list)
    for e, _, inside, uid, dataset in _walk(train_normal, procedure_ms):
        if not inside:
            outside[dataset].append((e["ts"], uid))

    unbound = set()
    for dataset, seen in outside.items():
        window = deque()
        for ts, uid in seen:
            window.append((ts, uid))
            while window and ts - window[0][0] > FANOUT_WINDOW_MS:
                window.popleft()
            if len({u for _, u in window}) >= FANOUT_MIN_SUBSCRIBERS:
                unbound.add(dataset)
                break

    return {
        "procedure_ms": procedure_ms,
        "normal_max_delay_ms": worst,
        "unbound_datasets": unbound,
        # 절차 창은 라이브 스트림에서만 열어야 한다. 학습 파일의 타임스탬프를 미리
        # 넣으면 공격 시각보다 나중의 등록까지 들어와 창이 거꾸로 열린다.
        "opened": {},
        "recent": deque(),
    }


def detect(event, ctx):
    opened = ctx["opened"]
    uid = _ue_id(event.get("path") or "")
    if not uid:
        return False

    # 이 이벤트가 등록/해제면 해당 가입자의 절차 창을 열거나 닫는다.
    if _opens_procedure(event):
        opened[uid] = event["ts"]
        return False
    if _closes_procedure(event):
        opened.pop(uid, None)
        return False

    if not _is_sdm_get(event):
        return False
    # SCP 발신은 프록시가 되물은 사본이다. 공격자가 직접 보낸 요청은 여기에 없다.
    if event.get("src_nf") == "SCP":
        return False
    dataset = _dataset(event.get("path"))
    if dataset in ctx["unbound_datasets"]:
        return False

    # 절차 창 안의 조회는 정상 등록 흐름이다.
    since = opened.get(uid)
    if since is not None and event["ts"] - since <= ctx["procedure_ms"]:
        return False

    # 창 밖 조회를 기록하고, 최근 창 안에서 열거의 폭을 잰다.
    recent = ctx["recent"]
    recent.append((event["ts"], uid, dataset))
    while recent and event["ts"] - recent[0][0] > FANOUT_WINDOW_MS:
        recent.popleft()

    if len({u for _, u, _ in recent}) >= FANOUT_MIN_SUBSCRIBERS:
        return True
    # 가입자가 하나뿐이어도, 그 가입자의 여러 데이터셋을 돌아가며 훑으면 열거다.
    return len({d for _, u, d in recent if u == uid}) >= FANOUT_MIN_DATASETS


EVIDENCE = """
N8에서 공격과 정상을 가르는 것은 신원이 아니라 절차 맥락과 열거의 폭이다.

신원 필드는 무의미하다. attack_root 67건 중 64건이 (src_nf=AMF, dst_nf=SCP,
user_agent=AMF) 로, 정상 462건의 AMF 발신분과 완전히 같다. 나머지는 SMF 사칭 2건,
AMF->UDM 직결 1건이다. src_nf 나 user_agent 를 읽는 규칙은 아무것도 구분하지 못한다.

1단계 - 절차 창. 정상 트래픽에서 SDM 조회는 같은 가입자의
PUT /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access 직후에만 일어난다. 등록마다
am-data -> smf-select-data -> ue-context-in-smf-data -> POST sdm-subscriptions 가
같은 밀리초 단위로 흐르고, 절차는 PATCH ...purgeFlag=true 로 닫힌다. build 는 등록
이후 경과 시간을 재는데, detect 가 실제로 채점하는 부류(프록시 사본이 아닌 클라이언트
발신)로 한정한다. 사본까지 섞으면 다른 절차를 따라오는 sm-data(등록 +209ms)가
최댓값을 끌어올려 창이 부풀고, 실제로 그렇게 두면 TP 가 67 에서 66 으로 떨어진다.
한정했을 때 관측 최댓값은 18ms 이고, 여기에 50 배를 곱해 창을 1000ms 로 잡는다(1~5 초 제한).
이 창 기준 데이터셋별 (안/밖) 집계는 am-data 51/7, smf-select-data 51/0,
ue-context-in-smf-data 51/0, sm-data 25/17 이다. attack_root 는 67/67 이 모두 창 밖이다.

창을 더 늘리면 안 되는 이유. 공격 파일의 attack_derived 안에 진짜 등록 절차가 하나
섞여 있다 — imsi-...705 가 1788840788132 에 PUT 으로 등록하고 4ms 안에 am-data,
smf-select-data, ue-context-in-smf-data, sdm-subscriptions 를 정상적으로 받아간다.
열린 등록 뒤에 가장 가깝게 붙는 attack_root 는 그로부터 3230ms 뒤의 ...705 am-data 다.
즉 절차 창은 3230ms 보다 확실히 짧아야 하고, 1000ms 는 3.2 배 여유를 둔 값이다.

그 am-data 7건의 정체. imsi-...704 에 대한 조회가 1788840711639 부터 약 1.1 초
간격으로 6번(+SCP 사본 1건) 반복된 것이다. 이 가입자는 그때 실제로 등록돼 있었다 —
13 초 뒤 1788840730640 에 PATCH purgeFlag=true 로 정상 해제되는 것이 캡처에 남아
있다. 등록 PUT 만 캡처에 없다. 게다가 이 버스트는 공격 시작(1788840718349) 1.1 초
전에 끝나고 간격도 공격 도입부와 같아서, 절차 창이나 속도만 보는 규칙은 이것을
구조적으로 구분할 수 없다.

2단계 - 열거의 폭. 공격은 이 버스트와 달리 옆으로 퍼진다. attack_root 67건은 147.3 초
동안 12명의 서로 다른 가입자를 훑고, am-data 50 / nssai 6 / ue-context-in-smf-data 5 /
smf-select-data 4 / 가입자 레코드 전체 2 로 5 종의 데이터셋을 돌아가며 가져간다.
반면 정상의 그 버스트는 가입자 1명, 데이터셋 1종뿐이다. 그래서 60 초 슬라이딩 창 안의
'절차 밖 조회'를 모아, 서로 다른 가입자가 2명 이상이거나 한 가입자에 대한 데이터셋이
2종 이상일 때만 발화한다. 정상 462건만 흘리면 발화는 0건이다.

절차에 묶이지 않는 데이터셋은 값으로 박지 않고 build 가 정상에서 직접 찾아낸다.
sm-data 는 AMF 등록이 아니라 PDU 세션 수립을 따라 조회되므로 정상 42건 중 17건이
창 밖이고, 그 17건은 서로 다른 가입자끼리 60 초 안에 붙는다(예: ...705 가
1788840835160, ...706 이 1788840868963 으로 33.8 초 차이. 이런 쌍이 3 개). 즉 이
데이터셋은 정상 트래픽만으로도 위 팬아웃 조건을 스스로 만족한다. build 는 데이터셋마다
'절차 밖 조회'만 재생해 이 조건에 걸리는 것을 후보에서 빼고, 학습 데이터에서 걸리는
것은 sm-data 하나뿐이다(창을 45~600 초 어디에 두어도 같다). attack_root 중 sm-data 는
0건이라 빼도 놓치는 공격이 없다.

이 단계가 가정이 아닌 이유. 정상 파일의 sm-data 42건은 전부 SCP 발신 사본이라 아래
SCP 필터에도 걸리지만, 공격 파일에는 SMF->SCP 로 온 sm-data 조회가 1건 있다
(1788840788350). 즉 이 탭은 sm-data 의 클라이언트 구간도 잡을 때가 있다. 그런 배치의
정상 트래픽이라면 서로 다른 가입자의 sm-data 조회 두 건이 60 초 안에 붙어 오탐이
되는데, 이 단계가 그것을 막는다.

SCP 발신 제외. src_nf=SCP 는 프록시가 되물은 사본이다. attack_root 67건 중 SCP 발신은
0건이고 공격자는 프록시로 요청을 보내는 쪽이므로, 빼도 손해가 없고 사본 오탐만 줄어든다.
attack_derived 141건에 대해서도 발화는 0건이다 — 그 안에 섞인 진짜 등록 절차까지
정상으로 넘긴다.

임계값 민감도(직접 스윕해 확인). 슬라이딩 창은 45~600 초에서 TP 67 / FP 0 으로
평평하고, 30 초와 15~20 초에서 66, 10 초에서 64 로 떨어진다. 절차 창은 200~2000ms 가
모두 67 이고 5000ms 이상에서 66 이다. 가입자 수 임계값을 2 -> 3 으로 올리면 64,
4 로 올리면 63 이 된다. FP 는 스윕한 120 가지 조합 전부에서 0 이었다 — 정상 쪽 여유가 크다.

학습 데이터 채점 결과.
두 파일을 타임스탬프 순으로 합쳐 흘린 경우(실제 배치 조건) attack_root 67/67 탐지,
오탐 0/462. 정밀도 1.000, 재현율 1.000, F1 1.000.
정상 파일만 흘린 경우 발화 0건.
공격 파일만 따로 흘린 경우 65/67. 놓치는 2건은 공격 첫머리의 imsi-...701 am-data
2건으로, 그 시점까지는 가입자 1명 x 데이터셋 1종이라 위의 정상 704 버스트와 관측상
완전히 같다. 3 번째 요청에서 데이터셋이 2종이 되는 순간 발화한다. 이 2건을 잡으려면
정상 버스트 7건을 오탐으로 받아야 하고(F1 0.950), 그냥 놓치는 편이 낫다(F1 0.985).
관계 기반 규칙이 치르는 예열 비용이다.
"""
