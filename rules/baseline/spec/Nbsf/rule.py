# Nbsf(PCF<->BSF) 인터페이스 침입 탐지 규칙 - 규격에서 유도한 무상태/무임계값 조건만 사용한다.

import json
import re
from urllib.parse import unquote

IFACE = "Nbsf"

# ---------------------------------------------------------------------------
# 규격에서 그대로 옮겨온 표. train_normal 은 쓰지 않는다.
# ---------------------------------------------------------------------------

# deployment.md "Communication model" 의 합법 hop 목록 그대로.
_HOPS = frozenset([
    ("PCF", "SCP"), ("SCP", "PCF"), ("BSF", "SCP"), ("SCP", "BSF"), ("SCP", "SCP"),
])

# TS29521_Nbsf_Management.yaml servers[0].url = '{apiRoot}/nbsf-management/v1'
_API_NAME = "nbsf-management"
_API_VERSION = "v1"

# paths: 의 컬렉션 자원과 그 자원이 정의한 메서드.
_COLLECTIONS = {
    "pcfBindings":      frozenset(["POST", "GET"]),
    "subscriptions":    frozenset(["POST"]),
    "pcf-ue-bindings":  frozenset(["POST", "GET"]),
    "pcf-mbs-bindings": frozenset(["POST", "GET"]),
}

# paths: 의 개별 자원({bindingId}/{subId})과 그 자원이 정의한 메서드.
_DOCUMENTS = {
    "pcfBindings":      frozenset(["DELETE", "PATCH"]),
    "subscriptions":    frozenset(["PUT", "DELETE"]),
    "pcf-ue-bindings":  frozenset(["DELETE", "PATCH"]),
    "pcf-mbs-bindings": frozenset(["PATCH", "DELETE"]),
}

# parameters 중 required: true 인 query 파라미터.
_REQUIRED_QUERY = {
    ("pcf-mbs-bindings", "collection", "GET"): ("mbs-session-id",),
}

# requestBody 가 required: true 인 오퍼레이션의 본문 제약.
# (스키마명, required 목록, anyOf-required 묶음, minItems:1 배열 속성)
_BODIES = {
    ("pcfBindings", "collection", "POST"): (
        "PcfBinding",
        ("dnn", "snssai"),
        (),
        ("addIpv6Prefixes", "addMacAddrs", "pcfIpEndPoints", "pcfSmIpEndPoints",
         "ipv4FrameRouteList", "ipv6FrameRouteList"),
    ),
    ("subscriptions", "collection", "POST"): (
        "BsfSubscription",
        ("events", "notifUri", "notifCorreId", "supi"),
        (),
        ("events", "addSnssaiDnnPairs"),
    ),
    ("subscriptions", "document", "PUT"): (
        "BsfSubscription",
        ("events", "notifUri", "notifCorreId", "supi"),
        (),
        ("events", "addSnssaiDnnPairs"),
    ),
    ("pcf-ue-bindings", "collection", "POST"): (
        "PcfForUeBinding",
        ("supi",),
        (("pcfForUeFqdn", "pcfForUeIpEndPoints"),),
        ("pcfForUeIpEndPoints",),
    ),
    ("pcf-mbs-bindings", "collection", "POST"): (
        "PcfMbsBinding",
        ("mbsSessionId",),
        (("pcfFqdn", "pcfIpEndPoints"),),
        ("pcfIpEndPoints",),
    ),
}

# 다른 인터페이스에 속하는 3GPP SBI 서비스 API 이름.
# nnrf-* 는 NRF 가 어떤 NF 에게든 보낼 수 있는 콜백(nf-status-notify)이 이 이름을
# 쓰므로 일부러 제외한다.
_FOREIGN_APIS = frozenset([
    "nudm-sdm", "nudm-uecm", "nudm-ueau", "nudm-ee", "nudm-pp", "nudm-niddau",
    "nudm-mt", "nudm-ssau", "nudm-rsds", "nudm-ueid",
    "nudr-dr", "nudr-group-id-map", "nudsf-dr",
    "namf-comm", "namf-evts", "namf-mt", "namf-loc", "namf-mbs-comm", "namf-mbs-bc",
    "nsmf-pdusession", "nsmf-event-exposure", "nsmf-nidd",
    "nausf-auth", "nausf-sorprotection", "nausf-upuprotection",
    "nnssf-nsselection", "nnssf-nssaiavailability",
    "npcf-am-policy-control", "npcf-smpolicycontrol", "npcf-policyauthorization",
    "npcf-bdtpolicycontrol", "npcf-ue-policy-control", "npcf-eventexposure",
    "npcf-am-policyauthorization", "npcf-mbspolicycontrol", "npcf-mbspolicyauth",
    "nchf-convergedcharging", "nchf-spendinglimitcontrol", "nchf-offlineonlycharging",
    "nsmsf-sms", "nsms-sms",
    "nnef-pfdmanagement", "nnef-eventexposure", "nnef-smcontext", "nnef-location",
    "nnef-authentication",
    "nlmf-loc", "ngmlc-loc", "n5g-eir-eic",
    "nnwdaf-eventssubscription", "nnwdaf-analyticsinfo", "nnwdaf-datamanagement",
    "nnwdaf-mlmodelprovision",
    "nnssaaf-nssaa", "nnssaaf-aiw", "neasdf-dnscontext",
    "ntsctsf-time-sync", "ntsctsf-asti",
    "nadrf-datamanagement", "ndccf-datamanagement", "nmfaf-3datarelay", "nmfaf-3carelay",
    "nmbsmf-tmgi", "nmbsmf-mbssession", "nupf-ee", "npanf-prosekey",
    "nnsacf-nsac", "nnsacf-slicehostcheck", "naanf-akma", "n5gddnmf-discovery",
])

# TS 29.510 Table 6.1.6.3.3-1 의 NFType 열거값(User-Agent 가 쓰는 값).
_NF_TYPES = frozenset([
    "NRF", "UDM", "AMF", "SMF", "AUSF", "NEF", "PCF", "SMSF", "NSSF", "UDR", "LMF",
    "GMLC", "5G_EIR", "SEPP", "UPF", "N3IWF", "AF", "UDSF", "BSF", "CHF", "NWDAF",
    "PCSCF", "CBCF", "HSS", "UCMF", "SOR_AF", "SPAF", "MME", "SCSAS", "SCEF", "SCP",
    "NSSAAF", "ICSCF", "SCSCF", "DRA", "IMS_AS", "AANF", "5G_DDNMF", "NSACF", "MFAF",
    "EASDF", "DCCF", "MB_SMF", "TSCTSF", "ADRF", "GBA_BSF", "CEF", "MB_UPF", "NSWOF",
    "PKMF", "MNPF", "SMS_GMSC", "SMS_IWMSC", "MBSF", "MBSTF", "PANF", "IP_SM_GW",
    "SMS_ROUTER", "5G_DDNMF",
])

# nbsf-management API 요청을 최초로 낸 NF 로 허용되는 NF 타입.
_UA_ALLOWED = frozenset(["PCF", "SCP"])

# RFC 3986 이 URI 에서 배제하는 문자(경로 부분에 날 것으로 나타날 수 없다).
_BAD_PATH_CHARS = set('<>"{}|\\^` \t')

_VERSION_RE = re.compile(r"^v\d+$")


def build(train_normal):
    """train_normal 은 무시한다. 규격에서 만든 조회표만 돌려준다."""
    return {
        "hops": _HOPS,
        "api_name": _API_NAME,
        "api_version": _API_VERSION,
        "collections": _COLLECTIONS,
        "documents": _DOCUMENTS,
        "required_query": _REQUIRED_QUERY,
        "bodies": _BODIES,
        "foreign_apis": _FOREIGN_APIS,
        "nf_types": _NF_TYPES,
        "ua_allowed": _UA_ALLOWED,
    }


# ---------------------------------------------------------------------------
# 보조 함수
# ---------------------------------------------------------------------------

def _nf(value):
    if not isinstance(value, str):
        return None
    v = value.strip().upper()
    return v or None


def _request_target(path):
    """스킴/권한부를 떼고 요청 타깃만 남긴다."""
    t = path.strip()
    if "://" in t:
        rest = t.split("://", 1)[1]
        slash = rest.find("/")
        t = rest[slash:] if slash >= 0 else "/"
    return t


def _split_target(target):
    t = target.split("#", 1)[0]
    if "?" in t:
        p, q = t.split("?", 1)
    else:
        p, q = t, ""
    return p, q


def _segments(raw_path):
    p = raw_path
    if len(p) > 1 and p.endswith("/"):
        p = p[:-1]
    segs = p.split("/")
    if segs and segs[0] == "":
        segs = segs[1:]
    return segs


def _query_keys(query):
    keys = set()
    for part in query.split("&"):
        if not part:
            continue
        keys.add(part.split("=", 1)[0])
    return keys


def _ua_nf_type(user_agent):
    """User-Agent 선두 토큰이 NF 타입 열거값이면 그 값을, 아니면 None."""
    if not isinstance(user_agent, str):
        return None
    token = re.split(r"[-/ ;,]", user_agent.strip(), maxsplit=1)[0]
    token = token.strip().upper()
    return token if token in _NF_TYPES else None


def _body_object(raw_body):
    """(파싱성공여부, 값). raw_body 가 없으면 (None, None)."""
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None, None
    try:
        return True, json.loads(raw_body)
    except Exception:
        return False, None


def _missing(body, field):
    return field not in body or body.get(field) is None


# ---------------------------------------------------------------------------
# detect
# ---------------------------------------------------------------------------

def detect(event, ctx):
    """이 요청 하나만 보고, 이 인터페이스가 실을 수 없는 것이면 True."""
    if not isinstance(event, dict):
        return False

    src = _nf(event.get("src_nf"))
    dst = _nf(event.get("dst_nf"))

    # [A] deployment.md - 배치가 허용하지 않는 hop.
    if src and dst and (src, dst) not in ctx["hops"]:
        return True

    path = event.get("path")
    if not isinstance(path, str) or not path.strip():
        return False

    target = _request_target(path)
    raw_path, query = _split_target(target)
    segs = _segments(raw_path)
    decoded = unquote(raw_path)

    # [L] 요청 타깃 자체가 URI 로 성립하지 않는 경우.
    for ch in decoded:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            return True
    if any(ch in _BAD_PATH_CHARS for ch in decoded):
        return True
    for seg in _segments(decoded):
        if seg in (".", ".."):
            return True

    lowered = [s.lower() for s in segs]

    # [C] 이 인터페이스에 속하지 않는 다른 서비스 API 를 실은 경우.
    for i, seg in enumerate(lowered):
        if seg in ctx["foreign_apis"] and i + 1 < len(lowered) and _VERSION_RE.match(lowered[i + 1]):
            return True

    if ctx["api_name"] not in lowered:
        return False
    idx = lowered.index(ctx["api_name"])

    # BSF -> PCF 방향(콜백 통지)은 소비자가 정한 임의의 URI 이므로 구조 검사를 하지 않는다.
    if src == "BSF" or dst == "PCF":
        return False

    method = event.get("method")
    method = method.strip().upper() if isinstance(method, str) else None

    # [D] servers: 가 정의한 API 버전이 아닌 경우.
    rest = segs[idx + 1:]
    if not rest:
        return True
    if rest[0].lower() != ctx["api_version"]:
        return True
    res = rest[1:]

    # [M] User-Agent 가 밝힌 NF 타입이 이 서비스의 소비자가 아닌 경우.
    ua_type = _ua_nf_type(event.get("user_agent"))
    if ua_type is not None and ua_type not in ctx["ua_allowed"]:
        return True

    # [E] paths: 에 없는 자원.
    if len(res) == 0 or len(res) > 2:
        return True
    name = res[0]
    if len(res) == 1:
        kind = "collection"
        allowed = ctx["collections"].get(name)
    else:
        kind = "document"
        if not res[1]:
            return True
        allowed = ctx["documents"].get(name)
    if allowed is None:
        return True

    if method is None:
        return False

    # [F] 그 자원이 정의하지 않은 메서드.
    if method not in allowed:
        return True

    key = (name, kind, method)

    # [G] required: true 인 query 파라미터의 부재.
    for param in ctx["required_query"].get(key, ()):
        if param not in _query_keys(query):
            return True

    ok, body = _body_object(event.get("raw_body"))
    if ok is None:
        return False

    # [J] 본문이 JSON 객체가 아닌 경우(모든 requestBody 스키마가 type: object).
    if method in ("POST", "PUT", "PATCH"):
        if ok is False:
            return True
        if not isinstance(body, dict):
            return True
    if not isinstance(body, dict):
        return False

    spec = ctx["bodies"].get(key)
    if spec is None:
        return False
    _schema, required, anyofs, arrays = spec

    # [H] required 로 선언된 본문 필드의 부재.
    for field in required:
        if _missing(body, field):
            return True

    # [I] anyOf-required 를 하나도 만족하지 않는 경우.
    for group in anyofs:
        if all(_missing(body, f) for f in group):
            return True

    # [K] minItems: 1 인 배열이 빈 배열로 온 경우.
    for field in arrays:
        value = body.get(field)
        if isinstance(value, list) and not value:
            return True

    return False


EVIDENCE = """
Nbsf (PCF <-> BSF) - 숫자도 상태도 없는 규격 유도 조건

모든 표는 build() 안/모듈 최상단에서 규격 원문으로부터 직접 만들었다.
train_normal 은 읽지 않는다. detect() 는 눈앞의 요청 하나만 본다.
어느 조건이든 필요한 필드가 없거나 None 이면 False 를 돌려준다.

[A] 배치가 허용하지 않는 hop
  근거: deployment.md "Communication model" -
        "Every request on this interface is relayed by the SCP, so exactly one end
         of a hop is the SCP. The legitimate hops are therefore
         PCF -> SCP, SCP -> PCF, BSF -> SCP, SCP -> BSF (plus SCP -> SCP)."
  조건: src_nf 와 dst_nf 가 둘 다 보이는데 그 쌍이 위 다섯 가지가 아니면 위반.
        PCF -> BSF 직결, AMF/SMF/UDM/UDR 등 다른 NF 의 개입이 모두 여기 걸린다.

[C] 이 인터페이스에 속하지 않는 서비스 API
  근거: operations.md 표 - 이 NF 쌍에 정의된 서비스는 Nbsf_Management 하나뿐이다.
        TS23501 7.2.15 Table 7.2.15-1 - BSF 가 제공하는 NF 서비스는 Nbsf_Management.
  조건: 경로 세그먼트가 알려진 3GPP SBI 서비스 API 이름(nudm-sdm, nudr-dr,
        nsmf-pdusession, npcf-smpolicycontrol ...)이고 바로 다음 세그먼트가 v<숫자>이면 위반.
        nnrf-* 는 NRF 가 어떤 NF 에게든 보내는 nf-status-notify 콜백이 그 이름을
        쓰므로 목록에서 일부러 뺐다(오탐 방지).

[D] servers: 가 정의하지 않은 API 버전
  근거: TS29521_Nbsf_Management.yaml servers[0].url = '{apiRoot}/nbsf-management/v1'.
  조건: nbsf-management 세그먼트 다음이 없거나 v1 이 아니면 위반.

[E] paths: 에 없는 자원
  근거: TS29521_Nbsf_Management.yaml paths: 에 있는 것은 정확히 여덟 개다.
        /pcfBindings, /pcfBindings/{bindingId}, /subscriptions, /subscriptions/{subId},
        /pcf-ue-bindings, /pcf-ue-bindings/{bindingId},
        /pcf-mbs-bindings, /pcf-mbs-bindings/{bindingId}
        TS29500 5.2.7.2 - "If the specified target resource does not exist, the NF
        shall reject the HTTP method with the HTTP status code 404 Not Found."
  조건: v1 뒤 세그먼트가 0개이거나 3개 이상, 또는 컬렉션 이름이 위 네 가지가 아니거나,
        개별 자원의 식별자 세그먼트가 비어 있으면 위반. 이름 비교는 대소문자를 구분한다
        (URI 경로는 대소문자를 구분하므로 /pcfbindings 는 정의된 자원이 아니다).

[F] 그 자원이 정의하지 않은 메서드
  근거: TS29521_Nbsf_Management.yaml 각 path 아래의 메서드 목록.
        /pcfBindings            -> post(CreatePCFBinding), get(GetPCFBindings)
        /pcfBindings/{bindingId}-> delete(DeleteIndPCFBinding), patch(UpdateIndPCFBinding)
        /subscriptions          -> post(CreateIndividualSubcription)
        /subscriptions/{subId}  -> put(ReplaceIndividualSubscription),
                                   delete(DeleteIndividualSubscription)
        /pcf-ue-bindings        -> post(CreatePCFforUEBinding), get(GetPCFForUeBindings)
        /pcf-ue-bindings/{bindingId} -> delete(DeleteIndPCFforUEBinding),
                                        patch(UpdateIndPCFforUEBinding)
        /pcf-mbs-bindings       -> post(CreatePCFMbsBinding), get(GetPCFMbsBinding)
        /pcf-mbs-bindings/{bindingId} -> patch(ModifyIndPCFMbsBinding),
                                         delete(DeleteIndPCFMbsBinding)
        TS29500 5.2.7.2 - "A request using an HTTP method which is not supported by any
        resource of a given 5GC SBI API shall be rejected with 501 Not Implemented",
        "If the NF supports the HTTP method for several resources in the API, but not
        for the target resource ... shall reject the request with 405 Method Not Allowed."
  조건: 자원은 맞으나 메서드가 그 자원의 목록에 없으면 위반.
        개별 바인딩 GET, /subscriptions GET, 모든 자원의 HEAD/OPTIONS 가 여기 걸린다.

[G] required: true 인 query 파라미터의 부재
  근거: TS29521_Nbsf_Management.yaml /pcf-mbs-bindings get(GetPCFMbsBinding)
        parameters: - name: mbs-session-id, in: query, required: true.
        TS29500 5.2.7.2 MANDATORY_QUERY_PARAM_MISSING -> 400 Bad Request.
  조건: GET /pcf-mbs-bindings 에 mbs-session-id 질의 파라미터가 없으면 위반.
        나머지 GET 의 파라미터는 모두 required: false 이므로 조건으로 쓰지 않았다.

[H] required 로 선언된 본문 필드의 부재
  근거: TS29521_Nbsf_Management.yaml components/schemas 의 required: 절.
        PcfBinding       required: [dnn, snssai]          -> POST /pcfBindings
        BsfSubscription  required: [events, notifUri, notifCorreId, supi]
                                                          -> POST /subscriptions,
                                                             PUT /subscriptions/{subId}
        PcfForUeBinding  required: [supi]                 -> POST /pcf-ue-bindings
        PcfMbsBinding    required: [mbsSessionId]         -> POST /pcf-mbs-bindings
        TS29500 5.2.7.2 MANDATORY_IE_MISSING -> 400 Bad Request.
  조건: raw_body 가 보이고 JSON 객체로 읽힐 때, 위 필드가 없거나 null 이면 위반.
        (해당 필드들은 어느 것도 nullable 이 아니다.)
        PATCH 본문 스키마(PcfBindingPatch, PcfForUeBindingPatch, PcfMbsBindingPatch)는
        required 가 없으므로 검사하지 않는다.

[I] anyOf-required 를 하나도 만족하지 않는 본문
  근거: TS29521_Nbsf_Management.yaml
        PcfForUeBinding anyOf: [required: [pcfForUeFqdn]], [required: [pcfForUeIpEndPoints]]
        PcfMbsBinding   anyOf: [required: [pcfFqdn]], [required: [pcfIpEndPoints]]
  조건: 해당 POST 본문에 그 묶음의 어느 속성도 없으면 위반.

[J] requestBody 가 JSON 객체가 아닌 경우
  근거: TS29521_Nbsf_Management.yaml 의 모든 requestBody 는 required: true 이고
        content 는 application/json 또는 application/merge-patch+json,
        스키마는 모두 type: object 이다.
        data/schema.md - raw_body 는 "있을 때는 JSON 원문 그대로다".
  조건: POST/PUT/PATCH 의 raw_body 가 보이는데 JSON 으로 파싱되지 않거나
        JSON 객체가 아니면(배열/문자열/숫자) 위반. raw_body 가 없으면 판단하지 않는다.

[K] minItems: 1 인 배열이 빈 배열로 온 경우
  근거: TS29521_Nbsf_Management.yaml 의 배열 속성에 붙은 minItems: 1.
        PcfBinding      - addIpv6Prefixes, addMacAddrs, pcfIpEndPoints,
                          pcfSmIpEndPoints, ipv4FrameRouteList, ipv6FrameRouteList
        BsfSubscription - events, addSnssaiDnnPairs
        PcfForUeBinding - pcfForUeIpEndPoints
        PcfMbsBinding   - pcfIpEndPoints
  조건: 그 속성이 본문에 있는데 빈 배열이면 위반.

[L] 요청 타깃이 URI 로 성립하지 않는 경우
  근거: RFC 3986 3.3 - 경로 세그먼트는 pchar 로만 이루어진다. 공백, 제어문자,
        <>"{}|\\^` 는 URI 에 날 것으로 올 수 없다.
        RFC 3986 5.2.4 - 클라이언트는 전송 전에 "." ".." 점-세그먼트를 제거한다.
        TS29501 4.4 의 자원 URI 구조에도 점-세그먼트는 없다.
  조건: 경로(질의 문자열 제외)를 퍼센트 디코딩한 뒤 제어문자/공백/URI 배제문자를
        포함하거나, 세그먼트가 "." 또는 ".." 이면 위반. %00 도 여기에 걸린다.
        질의 문자열에는 적용하지 않는다(snssai 등이 JSON 값을 싣는다).

[M] User-Agent 가 밝힌 NF 타입이 이 서비스의 소비자가 아닌 경우
  근거: TS29500 Table 5.2.2.2-1 User-Agent - "This header shall be mainly used to
        identify the NF type of the HTTP/2 client",
        "For Indirect communications, the User-Agent header in a request that is
         forwarded by the SCP ... shall identify the NF type of the original NF that
         issued the request (i.e. the SCP shall forward the header received in the
         incoming request)", NOTE 1 - 값은 TS29510 Table 6.1.6.3.3-1 의 NFType 열거값을 따른다.
        operations.md - 이 인터페이스의 Nbsf_Management 오퍼레이션은 전부 PCF -> BSF 이다.
        TS23501 Table 7.2.15-1 - Nbsf_Management 는 PCF 가 자신을 등록/해지하는 서비스.
  조건: nbsf-management 경로 요청인데 User-Agent 선두 토큰이 NFType 열거값이면서
        PCF 도 SCP 도 아니면 위반(AMF, SMF, UDM, UDR, BSF 등).
        선두 토큰이 NFType 열거값이 아니면(예: "Open5GS-...", "curl/8.4") 판단하지 않는다.
        이 열거값 형식은 "should" 이므로 형식 자체를 강제하지는 않는다.

검사 범위를 좁힌 곳과 그 이유

  - src_nf == BSF 이거나 dst_nf == PCF 인 요청에는 [D][E][F][G][H][I][J][K][M] 을
    적용하지 않는다. 그 방향은 operations.md 의 BSF Notification (POST {notifUri}) 인데,
    notifUri 는 BsfSubscription.notifUri 로 소비자가 정하는 임의의 URI 여서
    이 서비스의 paths: 로 검사할 대상이 아니다.
  - [A] [C] [L] 은 방향과 무관하게 적용한다.

일부러 쓰지 않은 조건

  - MBS 바인딩(/pcf-mbs-bindings) 미사용: deployment.md 의 NF 목록에 MBS 관련 NF 가
    없고 operations.md 도 "미배포 시 미사용 가능성" 이라고 적었지만, 금지한 것이 아니라
    가능성을 적은 것이므로 조건으로 만들지 않았다.
  - GET /pcfBindings 에 질의 파라미터가 하나도 없는 경우: OpenAPI 는 그 파라미터들을
    모두 required: false 로 선언한다. 규격이 금지하지 않는다.
  - 정의되지 않은 query 파라미터, 알 수 없는 본문 속성, 열거값 밖의 문자열:
    BsfEvent 와 BindingLevel 은 anyOf 에 forward-compatibility 용 자유 문자열 분기를
    두고 있어 열거값 밖의 값이 규격 위반이 아니다. 벤더 확장도 마찬가지다.
  - User-Agent 와 src_nf 의 불일치 자체: TS29500 이 SCP 에게 원 발신자의 User-Agent 를
    그대로 전달하라고 요구하므로, SCP -> BSF hop 에서 둘이 다른 것이 정상이다.
  - 응답 코드, 응답 본문, HTTP 헤더(3gpp-Sbi-*), 주소/포트: data/schema.md 가 이 스트림에
    없다고 명시한 것이라 조건으로 쓸 수 없다.

숫자도 상태도 없다. 윈도, 간격, 개수, 비율, 임계값을 쓰지 않았고, ctx 는 build() 가
만든 규격 조회표만 담으며 detect() 는 ctx 에 아무것도 쓰지 않는다. 배열의 minItems: 1
검사는 "빈 배열인가" 라는 스키마 자체의 구조 검사로만 구현했다.

코드에 남은 숫자는 트래픽에서 잰 값이 아니다. 경로 세그먼트 개수(0개, 2개 초과)는
OpenAPI 의 path 템플릿이 그 모양이기 때문이고, 0x20/0x7F 는 ASCII 제어문자의 경계다.
어느 쪽도 관측으로 정해진 값이 아니므로 트래픽이 바뀌어도 움직이지 않는다.
detect() 는 첫 요청에서도 마지막 요청에서도 같게 동작한다.
"""
