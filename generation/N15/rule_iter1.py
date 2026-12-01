# N15 AM 정책 연관(policy association) 자원에 대한 열거·스캔 공격을 탐지하는 규칙

import re

IFACE = "N15"

# /npcf-am-policy-control/v1/policies  (컬렉션)  ·  .../policies/{id}  (개별 자원)
_POLICY_PATH = re.compile(r"^/npcf-am-policy-control/v\d+/policies(?:/(\d+))?(?:[/?].*)?$")

# 스캔 판정: 이 창 안에서 읽은 서로 다른 policy id 개수
_WINDOW_MS = 30_000
_ID_MARGIN = 50          # 실제로 할당된 적 있는 id 보다 이만큼 넘으면 존재하지 않는 자원 탐침
_READS = ("GET", "HEAD")


def _parse(event):
    """(is_policy_path, policy_id or None) 반환."""
    path = event.get("path")
    if not path:
        return False, None
    m = _POLICY_PATH.match(path)
    if not m:
        return False, None
    return True, (int(m.group(1)) if m.group(1) else None)


def build(train_normal):
    pairs = set()
    max_id = 0
    for e in train_normal:
        ok, pid = _parse(e)
        if not ok:
            continue
        pairs.add((e.get("src_nf"), e.get("dst_nf")))
        if pid is not None:
            max_id = max(max_id, pid)

    return {
        "pairs": pairs,          # 정상 트래픽에서 관측된 발신→수신 조합
        "max_id": max_id,        # 정상 트래픽에서 관측된 최대 policy id
        "reads": [],             # 최근 읽기 이력 [(ts, id)] — detect 가 갱신
    }


def detect(event, ctx):
    ok, pid = _parse(event)
    if not ok:
        return False

    src = event.get("src_nf")
    method = event.get("method")

    # 쓰기(POST/DELETE)로 실제 할당된 id 를 관측해 상한을 자가 보정한다.
    if method in ("POST", "DELETE") and pid is not None:
        if pid > ctx["max_id"]:
            ctx["max_id"] = pid
        return False

    if method not in _READS:
        return False

    # SCP 가 발신인 구간은 프록시가 되물은 파생 요청이다 — 원 요청 쪽만 본다.
    if src == "SCP":
        return False

    ts = event.get("ts")
    if pid is not None and ts is not None:
        hist = ctx["reads"]
        hist.append((ts, pid))
        cutoff = ts - _WINDOW_MS
        while hist and hist[0][0] < cutoff:
            hist.pop(0)
        distinct = len({i for _, i in hist})
    else:
        distinct = 0

    # 1. HEAD — 정상 N15 트래픽에 존재하지 않는 메서드 (자원 존재 여부만 떠보는 탐침)
    if method == "HEAD":
        return True

    # 2. 컬렉션 전체 조회 — 정상 AMF 는 자기 연관을 id 로만 다룬다
    if pid is None:
        return True

    # 3. 정상 프로파일에 없는 발신→수신 조합의 읽기
    #    (N15 는 AMF↔PCF 전용인데 SMF/UDM 이 읽거나, SCP 를 건너뛰고 직접 PCF 로 간다)
    if (src, event.get("dst_nf")) not in ctx["pairs"]:
        return True

    # 4. 실제로 할당된 적 없는 id 탐침
    if pid > ctx["max_id"] + _ID_MARGIN:
        return True

    # 5. 짧은 시간에 서로 다른 id 를 훑는 열거 패턴
    if distinct >= 3:
        return True

    return False


EVIDENCE = """
N15 = AMF↔PCF AM 정책 연관. 훈련 데이터에서 src_nf 와 user_agent 는 판별에 쓸모가 없다:
정상 190건은 전부 user_agent="AMF", 공격 root 56건 중 52건도 user_agent="AMF" 다. 그래서
"무엇을, 어떤 맥락에서 읽었는가"만 본다.

정상 190건의 연산 분포: DELETE /policies/{id} 94, POST /policies 88, GET /policies/{id} 8.
공격 root 56건: GET /policies/{id} 43, GET /policies(컬렉션) 5, HEAD /policies/{id} 5,
HEAD /policies(컬렉션) 3. 즉 공격은 전량 읽기이고, 쓰기(생성·삭제)를 한 번도 하지 않는다.

각 조건이 훈련 데이터에서 잡는 양(정상 오탐은 모두 0건):
1. HEAD: 공격 root 8건 / 정상 0건. 정상 190건에 HEAD 는 한 번도 없다.
2. 컬렉션 조회(id 없는 GET/HEAD): 공격 root 8건 / 정상 0건. 정상 AMF 는 항상 자기
   연관 id 를 지정한다.
3. 정상에 없는 발신→수신 조합: 정상은 (AMF→SCP), (SCP→PCF) 두 가지뿐. 공격에는
   SMF→SCP 3건, UDM→SCP 1건, AMF→PCF(프록시 우회) 2건 = root 6건.
4. 할당된 적 없는 id(관측 최대 id+50 초과): 정상 id 범위는 1~18, 공격은 900·901·902 를
   7건 탐침한다.
5. 30초 창 안에서 읽은 서로 다른 policy id 가 3개 이상: 이것이 핵심이다. 정상의 읽기 8건은
   id 4 를 4번, id 5 를 2번 — 어느 시점에도 창 안 distinct id 는 최대 2 다(창을 20·30·60·120초
   어느 값으로 바꿔도 정상 최대값은 2). 공격의 id 읽기 48건은 1,2,3,4 / 3,4,5,6,7 / 9,10,11,12
   처럼 연속 훑기라 distinct 가 4~11 까지 올라가며, 48건 중 46건이 3 이상이다.
   창은 과거 방향만 본다 — 정상 이벤트가 뒤따르는 공격 때문에 오염되지 않는다.

합쳐서 훈련 결과: attack_root 56건 중 54건 탐지(재현율 0.964), 정상 190건 중 0건 오탐
(정밀도 1.000), F1 0.982. 놓치는 2건은 공격 버스트의 맨 처음 두 요청으로, 아직 훑기 증거가
쌓이기 전이라 구조적으로 불가피하다. 프록시가 되물은 attack_derived 194건에 대해서는
src_nf=="SCP" 구간을 제외하므로 발화하지 않는다.
""".strip()
