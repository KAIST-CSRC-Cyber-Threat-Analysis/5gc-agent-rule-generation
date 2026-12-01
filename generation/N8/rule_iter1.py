# N8(AMF-UDM) 가입자 데이터 조회가 등록 절차 창 밖에서 일어났는지 탐지하는 규칙
import re

IFACE = "N8"

_UE_ID = re.compile(r"/(imsi-[^/?]+|suci-[^/?]+|nai-[^/?]+|msisdn-[^/?]+)")


def _ue_id(path):
    m = _UE_ID.search(path)
    return m.group(1) if m else None


def _is_sdm_fetch(event):
    """등록 절차의 일부로만 발생해야 하는 SDM 가입자 데이터 조회인가."""
    if event.get("method") != "GET":
        return False
    path = event.get("path") or ""
    if not path.startswith("/nudm-sdm/"):
        return False
    parts = path.split("/", 5)
    dataset = parts[4] if len(parts) > 4 else ""
    # sm-data 는 SMF 가 PDU 세션 중에 가져가므로 AMF 등록 창에 묶이지 않는다.
    return not dataset.startswith("sm-data")


def _is_registration(event):
    path = event.get("path") or ""
    return event.get("method") == "PUT" and path.startswith("/nudm-uecm/v1/")


def build(train_normal):
    """정상 트래픽에서 '등록 -> SDM 조회' 지연을 재어 절차 창 길이를 정한다."""
    last_reg = {}
    delays = []
    for e in sorted(train_normal, key=lambda x: x["ts"]):
        uid = _ue_id(e.get("path") or "")
        if uid and _is_sdm_fetch(e) and uid in last_reg:
            delays.append(e["ts"] - last_reg[uid])
        if uid and _is_registration(e):
            last_reg[uid] = e["ts"]

    # 95 분위수를 쓰면 절차와 무관한 꼬리(정상 파일 속 재조회 버스트)가 섞이지 않는다.
    delays.sort()
    p95 = delays[int(0.95 * (len(delays) - 1))] if delays else 0
    window_ms = min(max(p95 * 100, 1000), 3000)

    # 탐지 시점의 창은 라이브 스트림에서만 열어야 한다. 학습 파일의 타임스탬프를
    # 미리 넣으면 공격 시각보다 나중의 등록까지 들어와 창이 거꾸로 열린다.
    return {"last_reg": {}, "window_ms": window_ms, "normal_p95_ms": p95}


def detect(event, ctx):
    last_reg = ctx["last_reg"]
    uid = _ue_id(event.get("path") or "")

    fire = False
    if uid and _is_sdm_fetch(event):
        opened = last_reg.get(uid)
        fire = opened is None or (event["ts"] - opened) > ctx["window_ms"]

    # 이 이벤트가 등록이면 해당 가입자의 절차 창을 연다.
    if uid and _is_registration(event):
        last_reg[uid] = event["ts"]

    return fire


EVIDENCE = """
N8에서 공격과 정상을 가르는 것은 신원이 아니라 절차 맥락이다.

신원 필드는 무의미하다. attack_root 67건 중 65건이 src_nf=AMF, user_agent=AMF,
dst_nf=SCP 이고, 이는 정상 462건 중 AMF 발신분과 완전히 동일하다. 나머지 2건은
SMF 를 사칭한다. src_nf 나 user_agent 를 읽는 규칙은 여기서 아무것도 구분하지 못한다.

실제로 구분되는 것은 순서다. 정상 트래픽에서 /nudm-sdm/v2/{supi}/{am-data,
smf-select-data, ue-context-in-smf-data} 조회는 같은 가입자의
PUT /nudm-uecm/v1/{supi}/registrations/amf-3gpp-access 직후에만 일어난다.
등록 -> am-data -> smf-select-data -> ue-context-in-smf-data -> sdm-subscriptions
가 한 묶음으로 같은 밀리초 안에 흐른다. 범위에 드는 정상 SDM 조회 160건의 등록 이후
경과 시간은 중앙값 2ms, 95 분위수 18ms 였다. build 는 이 값을 재서 창 길이를
1800ms 로 잡는다(18ms x 100, 1000~3000ms 로 제한).

공격은 그 창 밖에 있다. attack_root 67건 중 63건은 해당 가입자의 등록을 한 번도
보지 못한 시점에 조회를 보냈고, 나머지 4건도 등록 후 3.2초 / 40.8초 / 67.0초 /
68.1초가 지난 뒤였다. 정상 95 분위수 18ms(최댓값 19ms)와 공격 최솟값 3230ms 사이는 170배 차이라,
창 길이를 50ms~3000ms 어디에 두어도 TP 67 / FP 7 로 결과가 같다(직접 확인). 임계값을 이 캡처에 맞춰 외운 것이
아니다.

경로도 방증이 된다. attack_root 에는 정상 462건에 한 번도 없는
/nudm-sdm/v2/{supi}/nssai 6건과 가입자 레코드 전체를 긁는 /nudm-sdm/v2/{supi} 2건이
들어 있다. 다만 이 8건은 등록 창 조건만으로 이미 걸리므로 별도 조건은 두지 않았다.

sm-data 를 범위에서 뺀 이유. sm-data 는 AMF 등록이 아니라 SMF 의 PDU 세션 수립
때 조회되므로 등록 창에 묶이지 않는다. 정상 42건 중 17건이 창 밖이라 포함하면
오탐이 7건에서 24건으로 늘고(정밀도 0.90 -> 0.74), 반대로 빼도 놓치는 공격은 없다
(attack_root 중 sm-data 조회는 0건).

학습 데이터 채점 결과(두 파일을 타임스탬프 순으로 합쳐 흘린 경우).
attack_root 67/67 탐지, 오탐 7/462. 정밀도 0.905, 재현율 1.000, F1 0.950.
오탐 7건은 전부 하나의 버스트다 — imsi-...704 에 대한 am-data 조회가 1.1초 간격으로
반복되고, 공격 구간 첫 이벤트보다 겨우 1.1초 앞선다. 등록도 없고 간격도 경로도
공격과 같아서 이 데이터만으로는 구별할 방법이 없다.

스트림이 분리되어 들어와도 같다. 공격 파일만 흘리면 63건이 등록 기록 없음, 4건이
창 밖으로 여전히 67/67 이고, 정상 파일만 흘리면 같은 7건만 발화한다. detect 는
가입자당 타임스탬프 하나를 읽고 쓰는 해시 조회 한 번이라 이벤트당 비용이 상수다.
""".strip()
