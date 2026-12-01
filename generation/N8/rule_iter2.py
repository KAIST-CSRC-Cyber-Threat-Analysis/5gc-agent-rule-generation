# N8(AMF-UDM) SDM 가입자 데이터를 등록 절차 밖에서 여러 가입자에 걸쳐 훑는 열거 공격을 탐지하는 규칙
import re
from collections import deque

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


def _is_sdm_fetch(event):
    """등록 절차의 일부로만 발생해야 하는 SDM 가입자 데이터 조회인가."""
    if event.get("method") != "GET":
        return False
    path = event.get("path") or ""
    if not path.startswith("/nudm-sdm/"):
        return False
    # sm-data 는 AMF 등록이 아니라 SMF 의 PDU 세션 수립 때 조회되므로 등록 창에 묶이지 않는다.
    if _dataset(path).startswith("sm-data"):
        return False
    # SCP 발신은 프록시가 되물은 사본이다. 공격자가 직접 보낸 요청은 여기에 없다.
    return event.get("src_nf") != "SCP"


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


def build(train_normal):
    """정상 트래픽에서 '등록 -> SDM 조회' 지연을 재어 절차 창 길이를 정한다."""
    opened = {}
    delays = []
    for e in sorted(train_normal, key=lambda x: x["ts"]):
        uid = _ue_id(e.get("path") or "")
        if not uid:
            continue
        if _is_sdm_fetch(e) and uid in opened:
            delays.append(e["ts"] - opened[uid])
        if _opens_procedure(e):
            opened[uid] = e["ts"]
        elif _closes_procedure(e):
            opened.pop(uid, None)

    # 정상 절차 안의 조회는 등록 직후 수 ms 안에 끝난다. 관측 최댓값에 넉넉한 배수를
    # 곱해 창을 잡되, 캡처에 과적합되지 않도록 1~5 초로 제한한다.
    worst = max(delays) if delays else 0
    procedure_ms = min(max(worst * 50, 1000), 5000)

    return {
        "procedure_ms": procedure_ms,
        "normal_max_delay_ms": worst,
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

    if not _is_sdm_fetch(event):
        return False

    # 절차 창 안의 조회는 정상 등록 흐름이다.
    since = opened.get(uid)
    if since is not None and event["ts"] - since <= ctx["procedure_ms"]:
        return False

    # 창 밖 조회를 기록하고, 최근 창 안에서 열거의 폭을 잰다.
    recent = ctx["recent"]
    recent.append((event["ts"], uid, _dataset(event.get("path"))))
    while recent and event["ts"] - recent[0][0] > FANOUT_WINDOW_MS:
        recent.popleft()

    if len({u for _, u, _ in recent}) >= FANOUT_MIN_SUBSCRIBERS:
        return True
    # 가입자가 하나뿐이어도, 그 가입자의 여러 데이터셋을 돌아가며 훑으면 열거다.
    return len({d for _, u, d in recent if u == uid}) >= FANOUT_MIN_DATASETS


EVIDENCE = """
N8에서 공격과 정상을 가르는 것은 신원이 아니라 절차 맥락과 열거의 폭이다.

신원 필드는 무의미하다. attack_root 67건 중 64건이 src_nf=AMF, dst_nf=SCP,
user_agent=AMF 이고 이는 정상 462건의 AMF 발신분과 완전히 같다. 나머지는 SMF 사칭
2건, AMF->UDM 직결 1건이다. src_nf 나 user_agent 를 읽는 규칙은 아무것도 구분하지 못한다.

1단계 - 절차 창. 정상 트래픽에서 SDM 조회는 같은 가입자의
PUT /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access 직후에만 일어난다. 등록 51건
각각에 대해 am-data -> smf-select-data -> ue-context-in-smf-data -> sdm-subscriptions
가 같은 밀리초 안에 흐른다. 등록 이후 경과 시간의 관측 최댓값은 18ms 였고, build 는
이 값에 50 배를 곱해 절차 창을 1000ms 로 잡는다(1~5 초로 제한). 이 조건만으로
attack_root 67/67 을 걸러내지만 정상 84건의 SDM 조회 중 7건이 함께 걸린다.

그 7건의 정체. imsi-...704 에 대한 am-data 조회가 1788840711639 부터 1.1 초 간격으로
6번(+SCP 사본 1건) 반복된 것이다. 이 가입자는 해당 시점에 실제로 등록돼 있었다 —
13 초 뒤인 1788840730640 에 PATCH purgeFlag=true 로 정상 해제되는 것이 캡처에 남아
있다. 등록 PUT 자체가 캡처에 없을 뿐이다. 즉 절차 창만 보는 규칙은 이 재조회 버스트를
구조적으로 구분할 수 없다.

2단계 - 열거의 폭. 공격은 이 버스트와 달리 옆으로 퍼진다. attack_root 67건은 147 초
동안 12명의 서로 다른 가입자를 훑고, am-data / smf-select-data / ue-context-in-smf-data
/ nssai / 가입자 레코드 전체 5 종의 데이터셋을 돌아가며 가져간다. 반면 정상의 오탐
버스트는 가입자 1명, 데이터셋 1종뿐이다. 그래서 60 초 슬라이딩 창 안의 '절차 창 밖
조회'를 모아, 서로 다른 가입자가 2명 이상이거나 한 가입자에 대한 데이터셋이 2종 이상일
때만 발화한다. 정상 462건에는 이 조건을 만족하는 순간이 한 번도 없다.

임계값이 이 캡처에 맞춰진 것은 아니다. 절차 창 1000~5000ms, 슬라이딩 창 45~300 초
어디에 두어도 결과는 TP 67 / FP 0 으로 같다(직접 스윕해 확인). 가입자 수 임계값만
2 -> 3 으로 올리면 재현율이 0.81 로 떨어진다.

범위에서 뺀 것 두 가지. (1) sm-data 는 AMF 등록이 아니라 SMF 의 PDU 세션 수립 때
조회되므로 등록 창에 묶이지 않는다. 정상 42건 중 상당수가 창 밖이고, attack_root 중
sm-data 는 0건이라 빼도 놓치는 공격이 없다. (2) src_nf=SCP 는 프록시가 되물은 사본이다.
attack_root 67건 중 SCP 발신은 0건이므로 빼도 손해가 없고, 정상 사본 오탐만 줄어든다.
이 둘 중 하나만 빼도 학습 데이터에서는 FP 0 이지만, 둘 다 빼서 여유를 뒀다.

학습 데이터 채점 결과.
두 파일을 타임스탬프 순으로 합쳐 흘린 경우(실제 배치 조건): attack_root 67/67 탐지,
오탐 0/462. 정밀도 1.000, 재현율 1.000, F1 1.000.
정상 파일만 흘린 경우: 발화 0건.
공격 파일만 따로 흘린 경우: 65/67. 놓치는 2건은 공격 첫머리의 imsi-...701 am-data
반복 2건으로, 그 시점까지는 가입자 1명 x 데이터셋 1종이라 위의 정상 버스트와 관측상
구별되지 않는다. 3 번째 요청에서 데이터셋이 2종이 되는 순간 발화한다. 관계 기반
규칙이 치르는 예열 비용이고, 이를 없애려면 그 정상 버스트를 오탐으로 받아야 한다.
"""
