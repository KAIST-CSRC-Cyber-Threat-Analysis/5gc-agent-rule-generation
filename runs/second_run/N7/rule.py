# N7(npcf-smpolicycontrol) 정책 열거(enumeration) 탐지 규칙
import re

IFACE = "N7"

# /npcf-smpolicycontrol/v1/sm-policies      -> 컬렉션(목록) 조회
# /npcf-smpolicycontrol/v1/sm-policies/{id} -> 개별 정책 조회
_SMPOLICY = re.compile(r"^/npcf-smpolicycontrol/v\d+/sm-policies(?:/([^/]+))?$")

# 열거는 짧은 시간에 폭이 드러난다. 정상 조회끼리 우연히 겹치지 않을 만큼 좁게 잡는다.
WINDOW_MS = 15_000
# 열거가 확인된 뒤, 같은 캠페인의 후속 조회를 계속 본다.
COOLDOWN_MS = 20_000
# 재조회 신호는 '버스트 시작부'에서만 낸다. 알고 보니 그냥 긴 폴링이었을 때
# 오탐을 이 개수로 묶어 두기 위한 상한.
REREAD_MAX_EVENTS = 2


def _policy_read(event):
    """(정책 조회인가, 정책 식별자) 를 돌려준다. 컬렉션 목록 조회면 식별자는 None."""
    if event.get("method") != "GET":
        return False, None
    path = event.get("path")
    if not path:
        return False, None
    m = _SMPOLICY.match(path.split("?")[0].rstrip("/"))
    if not m:
        return False, None
    return True, m.group(1)


def _reads(events):
    """정상 트래픽 중 '공격자가 보낸 쪽 leg' 에 해당하는 정책 조회만 시각순으로 추린다."""
    out = []
    for e in events:
        if e.get("iface") != IFACE or e.get("src_nf") == "SCP":
            continue
        ok, pid = _policy_read(e)
        if ok and e.get("ts") is not None:
            out.append((e["ts"], pid))
    out.sort()
    return out


def build(train_normal):
    """정상 트래픽에서 두 가지를 재어 임계값으로 쓴다.
    (1) 한 창 안에 조회되는 서로 다른 정책 수의 상한 -> 열거 폭 임계
    (2) 같은 정책을 잇달아 폴링할 때의 최대 간격 -> 버스트 경계
    """
    reads = _reads(train_normal)

    max_ids = 0
    win = []
    for ts, pid in reads:
        win.append((ts, pid))
        while win and ts - win[0][0] > WINDOW_MS:
            win.pop(0)
        max_ids = max(max_ids, len({p for _, p in win if p is not None}))

    # 같은 식별자 연속 조회 사이의 최대 간격. 정상 폴링 주기의 상한이다.
    max_gap = 0
    last = {}
    for ts, pid in reads:
        if pid is not None and pid in last:
            max_gap = max(max_gap, ts - last[pid])
        last[pid] = ts

    return {
        # 정상에서 관측된 최대 폭보다 하나 넓으면 열거로 본다 (정상 max_ids=1 -> 임계 2).
        "fanout_thresh": max(2, max_ids + 1),
        # 정상 트래픽에 컬렉션 목록 조회가 존재하는가. 없다면 그 자체가 열거 신호다.
        "collection_seen": any(pid is None for _, pid in reads),
        # 정상 폴링 주기(1.13초)보다 한참 큰 값이어야 폴링이 쪼개지지 않는다.
        "burst_gap": max(30_000, 20 * max_gap),
        "win": [],
        "latch_until": None,
        # 식별자별 조회 이력: (마지막 조회 시각, 현재 버스트 길이, 버스트 번호)
        "hist": {},
    }


def detect(event, ctx):
    if event.get("iface") != IFACE:
        return False

    ok, pid = _policy_read(event)
    if not ok:
        return False

    # SCP 가 되보낸 leg 는 공격자가 보낸 요청 자체가 아니다.
    if event.get("src_nf") == "SCP":
        return False

    ts = event.get("ts")
    if ts is None:
        return False

    # 발신자 신원(src_nf·user_agent)은 검증되지 않으므로 창을 신원별로 쪼개지 않는다.
    win = ctx["win"]
    win.append((ts, pid))
    while win and ts - win[0][0] > WINDOW_MS:
        win.pop(0)

    # 같은 식별자를 '끝난 지 오래된 버스트' 이후에 다시 조회하는가.
    reread = False
    if pid is not None:
        last_ts, blen, bnum = ctx["hist"].get(pid, (None, 0, 0))
        if last_ts is None or ts - last_ts > ctx["burst_gap"]:
            bnum += 1
            blen = 1
        else:
            blen += 1
        ctx["hist"][pid] = (ts, blen, bnum)
        # 두 번째 이후의 버스트. 시작 몇 건만 본다 — 결국 긴 폴링이었다면 곧 멈춘다.
        reread = bnum >= 2 and blen <= REREAD_MAX_EVENTS

    # 1) 식별자 없는 컬렉션 목록 조회 — 정상 트래픽에 전혀 없는 동작
    # 2) 한 창 안에서 서로 다른 정책 식별자를 여러 개 조회 — 열거의 정의 그대로
    enumerating = (pid is None and not ctx["collection_seen"]) or (
        len({p for _, p in win if p is not None}) >= ctx["fanout_thresh"]
    )

    if enumerating:
        ctx["latch_until"] = ts + COOLDOWN_MS
        return True

    # 3) 이미 열거가 확인된 직후라면, 폭이 잠시 좁아져도 같은 캠페인으로 본다.
    latch = ctx["latch_until"]
    if latch is not None and ts <= latch:
        return True

    # 4) 폭이 아직 드러나지 않은 캠페인 첫머리 — 이미 조회가 끝난 정책의 재조회.
    return reread


EVIDENCE = """
N7(npcf-smpolicycontrol)에서 신원 필드는 아무것도 가르지 못한다. 공격 루트 56건 중 53건이
src_nf=SMF·user_agent=SMF 이고, 정상 조회 6건(+프록시 leg 1건)도 전부 src_nf=SMF·
user_agent=SMF·raw_body=null 이다. 공격의 첫 조회와 정상 폴링의 첫 조회는 ts 를 빼면
관측 가능한 여덟 필드가 완전히 같은 줄이다. 그래서 발신자 이름을 읽는 조건은 원리상 무의미하다.

가르는 것은 '무엇을, 언제, 몇 개나 건드렸는가' 라는 관계다.

- 정상 301건: POST /sm-policies(생성) 154건, POST /sm-policies/{id}/delete(해제) 140건,
  GET /sm-policies/{id} 7건. 프록시 leg 를 뺀 GET 은 6건이고, 74,535초 전체에서 **단 한 번의
  버스트**이며 **전부 같은 식별자(4)** 를 1.07~1.13초 간격으로 폴링한 것이다. 15초 창 기준
  한 창 안의 서로 다른 식별자 수는 최대 1, 같은 식별자 재조회 최대 간격은 1.132초였다.
  컬렉션 목록 조회(GET /sm-policies)는 0건이다.
- 공격 루트 56건: 전부 GET. 52건이 /sm-policies/{id} 이며 식별자가
  1,2,3,4,5,6,8,9,10,11,12,900,901,902 로 **14개에 걸쳐 훑는다**(존재하지 않는 900번대 포함).
  나머지 4건은 컬렉션 목록 조회다. 공격은 시작 3.5초 만에 서로 다른 식별자 2개(4, 5)에
  도달하고, 99초 동안 56건을 보낸다.

규칙은 네 가지를 본다.
(1) 정상에 없는 컬렉션 목록 조회.
(2) 15초 창 안에서 서로 다른 정책 식별자 2개 이상 조회(정상 최대 1 + 1).
(3) (1)(2) 가 확인된 뒤 20초 빗장 — 공격 말미처럼 한 식별자(8)만 반복해 폭이 좁아지는 구간도
    같은 캠페인으로 이어 잡는다.
(4) 이미 끝난 폴링 버스트(간격 30초 초과로 구분)의 식별자를 **다시** 조회하는 것.

(4) 가 이번에 추가된 조건이고, 앞서 놓쳤던 공격 첫 2건을 잡는다. 공격은 정상 SMF 가
66114.7~66120.2초에 폴링을 끝낸 바로 그 식별자 4 를 66193.7초(73.5초 뒤)에 다시 읽으면서
시작한다. 정상 트래픽에서 같은 식별자의 두 번째 버스트는 **0건**이다(식별자 4 의 버스트 1개뿐).
임계 30초는 정상 폴링 주기 1.132초의 26배이므로 정상 폴링이 쪼개질 여지가 없다.
(4) 는 build 가 train_normal 에서 이력을 미리 채우지 않고 **스트림에서 본 조회만** 쓴다.
평가용 정상 트래픽의 첫 폴링 버스트가 학습셋 이력 때문에 발화하는 일을 막기 위한 것이다.

(4) 의 오탐 위험은 알고 있다. 정상 SMF 가 같은 정책을 30초 넘게 쉬었다가 다시 폴링하면
발화한다. 그래서 (4) 는 새 버스트의 **처음 2건까지만** 발화하고 그 뒤로는 침묵한다.
합성 정상으로 실측한 상한이다 — 같은 정책 6건 폴링 후 5분 쉬고 다시 6건 폴링은 12건 중 2건,
10분 간격으로 3회 재폴링은 18건 중 4건(재폴링 1회당 2건), 폴링 중간에 31초 지연이 한 번
끼어든 경우는 8건 중 2건 발화했다. 버스트가 길어져도 오탐 수는 늘지 않는다. 서로 다른 정책을
한 시간 간격으로 폴링하는 경우는 12건 중 0건이다.
반면 공격은 3번째 요청에서 식별자 5 로 넘어가 (2) 에 걸리므로, 상한 2 로도 캠페인 전체가
잡힌다. 정상이 본 적 없는 식별자로 시작하는 열거(합성 12건)도 10건이 잡힌다 — (4) 가
도움을 못 주는 경우에도 (2)(3) 이 남는다.

학습 데이터 실측(정상 301 + 공격 190 을 시각순으로 병합해 채점기와 같은 순서로 투입):
공격 루트 56건 전부 탐지(재현율 1.000), 정상 301건 중 오탐 0건(정밀도 1.000), F1 1.000.
정상만 투입·파일 분리 투입에서도 오탐 0건이다. 합성 정상(한 정책 55건 연속 폴링, 5분 간격
서로 다른 정책 조회, 생성/해제만 반복, 타 인터페이스)에서도 발화 0건이다.
""".strip()
