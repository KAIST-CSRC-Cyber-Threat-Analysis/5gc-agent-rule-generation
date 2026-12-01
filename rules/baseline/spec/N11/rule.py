# N11(AMF<->SMF) 인터페이스가 규격상 실어 나를 수 없는 요청만 골라내는 무상태·무임계 탐지 규칙

import json
import re

IFACE = "N11"

# ---------------------------------------------------------------------------
# 아래 표는 전부 규격 문서에서 그대로 옮겨 적은 것이다. 트래픽에서 측정한 값은
# 하나도 없고, 숫자(윈도·카운트·임계)도 상태(이전 이벤트 기억)도 쓰지 않는다.
# ---------------------------------------------------------------------------

# spec/openapi/TS29502_Nsmf_PDUSession.yaml -> servers: '{apiRoot}/nsmf-pdusession/v1'
API_NAME = "nsmf-pdusession"
API_VERSION = "v1"

# 경로 전수표(옛 C5)와 메서드 전수표(옛 C7)는 삭제했다. 이 배치는 규격에 없는
# GET /nsmf-pdusession/v1/sm-contexts/{smContextRef} 를 평시에 쓴다. 자세한 근거는
# EVIDENCE 의 "Deleted" 항목 참조. 남은 조건이 근거를 대는 자원만 아래에 적는다.

# TS 23.502 5.2.8.2.2 Nsmf_PDUSession_Create 입력 필수 "V-SMF ID or I-SMF ID" —
# /pdu-sessions 트리의 소비자는 V-SMF/I-SMF 이고 AMF 가 아니다.
PDU_SESSIONS_TREE = "pdu-sessions"

# spec/openapi/TS29502_Nsmf_PDUSession.yaml -> components.schemas.<X>.required
#   SmContextCreateData.required : servingNfId, servingNetwork, anType, smContextStatusUri
#   SendMoDataReqData.required   : moData
# (SmContextUpdateData / SmContextReleaseData / SmContextRetrieveData 는 required 없음)
# 앞 원소는 경로 세그먼트 패턴이고 None 은 자리표시자 한 칸을 뜻한다.
REQUIRED_BODY = (
    (("sm-contexts",),
     ("servingNfId", "servingNetwork", "anType", "smContextStatusUri")),
    (("sm-contexts", None, "send-mo-data"),
     ("moData",)),
)

# deployment.md "Communication model" 의 적법한 홉 목록을 그대로 옮긴 것
ALLOWED_HOPS = (
    ("AMF", "SCP"),
    ("SCP", "AMF"),
    ("SMF", "SCP"),
    ("SCP", "SMF"),
    ("SCP", "SCP"),
)

# 5GC NF 타입 이름. src_nf/dst_nf 값을 NF 타입으로 해석할 때만 쓴다.
# 해석되지 않는 값은 "보이지 않는 것"으로 취급하고 홉 조건을 건너뛴다.
KNOWN_NF = (
    "AMF", "AUSF", "BSF", "NRF", "NSSF", "PCF", "SCP", "SMF", "UDM", "UDR",
    "UPF", "NEF", "NWDAF", "CHF", "SEPP", "UDSF", "LMF", "SMSF", "GMLC",
    "EIR", "AF", "NSSAAF", "SCEF", "MME", "EASDF", "TSCTSF", "NSACF",
    "HSS", "AAA", "RAN", "GNB", "UE",
)

_NF_SPLIT = re.compile(r"[^A-Za-z0-9]+")
_NF_SUFFIXED = re.compile(r"^([A-Z]+)[0-9]+$")


def build(train_normal):
    """train_normal 은 쓰지 않는다. 규격에서 만든 조회표만 돌려준다."""
    return {
        "api_name": API_NAME,
        "api_version": API_VERSION,
        "pdu_sessions_tree": PDU_SESSIONS_TREE,
        "required_body": REQUIRED_BODY,
        "allowed_hops": frozenset(ALLOWED_HOPS),
        "known_nf": frozenset(KNOWN_NF),
    }


def _nf(value, known):
    """와이어에서 본 NF 이름을 NF 타입으로 해석. 해석 불가면 None."""
    if not isinstance(value, str):
        return None
    for token in _NF_SPLIT.split(value.strip().upper()):
        if not token:
            continue
        if token in known:
            return token
        m = _NF_SUFFIXED.match(token)
        if m and m.group(1) in known:
            return m.group(1)
    return None


def _segments(path):
    """경로에서 질의/프래그먼트를 떼고 빈 세그먼트를 없앤 목록."""
    p = path.split("#", 1)[0].split("?", 1)[0]
    return [s for s in p.split("/") if s]


def _required_for(res_segs, table):
    """required 본문 필드가 정의된 자원이면 그 필드 목록. 아니면 None."""
    for pattern, required in table:
        if len(pattern) != len(res_segs):
            continue
        for t, r in zip(pattern, res_segs):
            if t is not None and t != r.lower():
                break
        else:
            return required
    return None


def _parse_body(raw):
    """본문을 JSON 으로 읽는다. 읽히지 않으면 None(= 보이지 않음)."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None


def detect(event, ctx):
    """이 요청 하나가 N11 이 규격상 실어 나를 수 없는 것이면 True."""
    if not isinstance(event, dict):
        return False

    iface = event.get("iface")
    if isinstance(iface, str) and iface.strip().upper() != IFACE:
        return False

    known = ctx["known_nf"]
    src = _nf(event.get("src_nf"), known)
    dst = _nf(event.get("dst_nf"), known)

    # C1. deployment.md "Communication model": 적법한 홉은 AMF->SCP, SCP->AMF,
    #     SMF->SCP, SCP->SMF, SCP->SCP 뿐이다.
    if src is not None and dst is not None:
        if (src, dst) not in ctx["allowed_hops"]:
            return True

    path = event.get("path")
    if not isinstance(path, str) or not path.strip():
        return False
    segs = _segments(path)

    lower = [s.lower() for s in segs]
    api_name = ctx["api_name"]
    has_api = api_name in lower

    # C2. SMF 로 들어가는 요청은 Nsmf_PDUSession API 여야 한다.
    #     operations.md: N11 에 정의된 오퍼레이션은 전부 Nsmf_PDUSession.
    if dst == "SMF" and not has_api:
        return True

    # C3. Nsmf_PDUSession 은 SMF 가 producer 다. AMF 를 향해 가는 홉이
    #     이 API 경로를 들고 있으면 producer/consumer 역할이 뒤집힌 것이다.
    if has_api and (dst == "AMF" or src == "SMF"):
        return True

    if not has_api:
        return False

    i = lower.index(api_name)
    rest = segs[i + 1:]

    # C4. OpenAPI servers: '{apiRoot}/nsmf-pdusession/v1' — v1 외의 버전은 없다.
    if not rest or rest[0].lower() != ctx["api_version"]:
        return True

    res_segs = rest[1:]
    if not res_segs:
        return False

    # C5(경로 전수표) 와 C7(메서드 전수표) 은 삭제했다. EVIDENCE "Deleted" 참조.

    # C6. 소비자가 AMF 가 아닌 자원 트리(/pdu-sessions = V-SMF/I-SMF 용)
    if res_segs[0].lower() == ctx["pdu_sessions_tree"]:
        return True

    # C8. required 본문 필드 누락. required 목록은 그 자원의 post: requestBody 에서
    #     온 것이므로 POST 로 관측된 요청에만 적용한다.
    method = event.get("method")
    if isinstance(method, str) and method.strip():
        if method.strip().upper() != "POST":
            return False

    body = _parse_body(event.get("raw_body"))
    if body is not None:
        if isinstance(body, dict):
            inner = body.get("jsonData")
            if isinstance(inner, dict):
                body = inner
            required = _required_for(res_segs, ctx["required_body"])
            if required and body:
                for field in required:
                    if field not in body:
                        return True
        else:
            # 모든 요청 스키마가 type: object 다. object 가 아닌 본문은 스키마 위반.
            return True

    return False


EVIDENCE = """
N11 (AMF <-> SMF) - stateless, number-free conditions.

Every table in rule.py is transcribed from the documents below. build() ignores
train_normal; detect() reads only the single event in front of it and never
stores anything. No window, count, rate, ratio, interval or timeout appears.

Scope gate
  iface: an event whose `iface` is present and is not "N11" is not judged here
  (returns False). Missing fields always return False - absence of evidence is
  not evidence.

C1  Hop not allowed by the deployment
    Source: deployment.md, "Communication model": "The legitimate hops are
    therefore `AMF -> SCP` . `SCP -> AMF` . `SMF -> SCP` . `SCP -> SMF` (plus
    `SCP -> SCP` ...)". Also deployment.md table row "Network functions
    deployed: AMF, AUSF, BSF, NRF, NSSF, PCF, SCP, SMF, UDM, UDR" and
    "This interface carries: AMF <-> SMF".
    Fires when both src_nf and dst_nf resolve to a 5GC NF type and the ordered
    pair is not one of those five. This covers a direct AMF->SMF hop that skips
    the SCP, a reversed or self-directed hop, and any third NF (deployed or not)
    appearing on this interface.
    Guard: if either endpoint string cannot be resolved to an NF type, the
    condition is skipped, not fired.

C2  A request delivered to the SMF that is not addressed to Nsmf_PDUSession
    Source: operations.md, table "N11 - 이 인터페이스의 제어 오퍼레이션": every
    operation defined on this interface belongs to the Nsmf_PDUSession service
    (TS 29.502). spec/openapi/TS29502_Nsmf_PDUSession.yaml, `servers.url`:
    '{apiRoot}/nsmf-pdusession/v1' - the service's resource URIs always contain
    the apiName segment "nsmf-pdusession".
    Fires when dst_nf is the SMF and no path segment equals "nsmf-pdusession",
    i.e. the SMF is being asked to serve some other API (a different service's
    resource tree, a bare or traversal path, an administrative URL).
    The segment is looked up anywhere in the path, not only at position 0,
    because TS 29.500 clause 5.2.2 states ":path ... includes the optional
    deployment-specific string of the Resource URI ... apiRoot part", so an
    operator prefix may precede the apiName.
    Deliberately limited to dst_nf == SMF: on the AMF -> SCP hop the ultimate
    producer is not observable in these eight fields, so it is not asserted.

C3  Producer/consumer roles inverted
    Source: spec/openapi/TS29502_Nsmf_PDUSession.yaml, `info.title`
    "Nsmf_PDUSession" / description "SMF PDU Session Service" - the SMF is the
    producer. TS 23.502 clauses 5.2.8.2.5 / 5.2.8.2.6 / 5.2.8.2.7: the AMF
    invokes CreateSMContext / UpdateSMContext / ReleaseSMContext on the SMF.
    Fires when a request whose destination is the AMF (dst_nf == AMF) or whose
    origin is the SMF (src_nf == SMF) carries an "nsmf-pdusession" path: the AMF
    never serves this API. deployment.md deploys a single SMF, so there is no
    second SMF that could be the producer either.
    The only SMF -> AMF operation on this interface, smContextStatusNotification
    (operations.md; yaml `/sm-contexts` -> callbacks ->
    '{$request.body#/smContextStatusUri}'), is sent to an AMF-chosen callback
    URI, so nothing legitimate in that direction carries this apiName.

C4  Wrong API version
    Source: spec/openapi/TS29502_Nsmf_PDUSession.yaml, `servers.url`:
    '{apiRoot}/nsmf-pdusession/v1'. v1 is the only version this API defines.
    Fires when the segment following "nsmf-pdusession" is missing or is not
    "v1".

C5  DELETED - was "path not defined in the OpenAPI `paths:`"
    It asserted that the resource part after "/nsmf-pdusession/v1/" must match
    one of the ten templates in `paths:`, and it named
    /sm-contexts/{smContextRef} as the clearest example of a path that cannot
    exist. Ordinary traffic in this deployment contains
    GET /nsmf-pdusession/v1/sm-contexts/{smContextRef}, so that assertion is
    false here.
    Checked before deleting, in this order:
      1. spec/openapi/TS29502_Nsmf_PDUSession.yaml `paths:` - the ten entries
         are /sm-contexts, /sm-contexts/{smContextRef}/{retrieve,modify,
         release,send-mo-data}, /pdu-sessions, and
         /pdu-sessions/{pduSessionRef}/{modify,release,retrieve,
         transfer-mo-data}. /sm-contexts/{smContextRef} is not among them, so
         this is not a transcription gap in the table.
      2. That resource is not defined at all, so it defines no method either.
      3. operations.md lists no read/GET operation on an individual SM context
         for the AMF-SMF pair; its five AMF->SMF rows are all POST.
    All three are "no": the standard does not define this, and it also does not
    forbid it. TS 29.500 clause 4.6.1 lets an NF expose resources beyond those
    an API specification lists, and nothing in TS 23.501 clause 4.2.7 or
    TS 23.502 clause 5.2.8.2 makes the AMF-SMF reference point exclusive to the
    ten templates. An individual-SM-context read is an implementation freedom
    this deployment exercises, so the condition asserted "this cannot happen"
    about something that happens in ordinary operation.
    Deleted rather than excepted: carving out /sm-contexts/{smContextRef}
    specifically would leave the same wrong claim standing for the next
    deployment's own extra path.

C6  A resource tree whose consumer is not the NF on this side of the interface
    Source: spec/openapi/TS29502_Nsmf_PDUSession.yaml, /pdu-sessions* request
    bodies ("representation of the PDU session to be created in the H-SMF or
    SMF", schemas PduSessionCreateData / HsmfUpdateData / VsmfUpdateData).
    TS 23.502 clause 5.2.8.2.2 Nsmf_PDUSession_Create, "Input, Required: SUPI,
    V-SMF ID or I-SMF ID, V-SMF SM Context ID or I-SMF SM Context ID, ..." -
    the consumer of the /pdu-sessions tree is a V-SMF or I-SMF (N16), never the
    AMF. operations.md lists no /pdu-sessions operation for N11, and
    deployment.md deploys exactly one SMF and no SEPP, so no V-SMF/I-SMF exists
    in this core.
    Fires on any /nsmf-pdusession/v1/pdu-sessions... request on N11. Now that
    C5 is gone this is decided by the first resource segment being
    "pdu-sessions", not by a lookup in a full path table: it is a positive
    claim about one named resource tree, so an unlisted path elsewhere in the
    API no longer reaches it.

C7  DELETED - was "a method the resource does not define"
    It asserted that POST is the only method this API ever carries, because
    spec/openapi/TS29502_Nsmf_PDUSession.yaml defines `post:` on all ten paths
    and no `get:`/`put:`/`patch:`/`delete:` anywhere. Ordinary traffic in this
    deployment carries GET on an nsmf-pdusession path, so the assertion is
    false here.
    The same three checks as C5 come back "no": the yaml defines no GET on any
    resource, so this is not a missing row in the method table; the target
    resource is not in `paths:` at all; and operations.md lists no GET
    operation for this NF pair. The deployment serves a method this API
    specification does not enumerate, which TS 29.500 does not forbid - its
    clause 5.2.7.2 text about 501/405 describes what a producer answers for a
    method it does not support, not a guarantee that no producer supports more.
    Deleted rather than narrowed to a method allow-list per template: the
    observed request is a non-standard method on a non-standard path, and
    keeping either half of the claim would re-fire on the same vendor
    introspection endpoint.

C8  A required body field that is absent
    Source: spec/openapi/TS29502_Nsmf_PDUSession.yaml,
      components.schemas.SmContextCreateData.required:
        servingNfId, servingNetwork, anType, smContextStatusUri
        -> checked on POST /nsmf-pdusession/v1/sm-contexts
      components.schemas.SendMoDataReqData.required: moData
        -> checked on POST .../sm-contexts/{smContextRef}/send-mo-data
    Both request bodies are `required: true` in the same file, and both
    `required` lists are read off the `post:` operation, so the check is
    applied only to requests observed as POST. With C5 and C7 gone the two
    resources are identified by matching those two segment patterns directly
    ({smContextRef} matching any one segment); no other path is asserted about.
    Also: every request schema in this API is `type: object`, so a body that
    parses as JSON but is not an object violates the schema.
    Guards, so that this never fires on ordinary traffic:
      - raw_body is usually null (data/schema.md); a missing or unparsable body
        (e.g. a raw multipart/related payload) is skipped, not fired.
      - if the parsed object wraps the JSON part as "jsonData" (the multipart
        part name in the yaml `encoding:` block), that inner object is used.
      - an empty object is skipped.
    SmContextUpdateData, SmContextReleaseData and SmContextRetrieveData declare
    no `required` list, so nothing is asserted about /modify, /release or
    /retrieve bodies.

Conditions deliberately NOT written
  - Enum values. Every enumeration in this API (RequestType, AccessType,
    HoState, UpCnxState, N2SmInfoType, Cause, ResourceStatus, DnnSelectionMode,
    ...) is encoded as `anyOf: [ {enum...}, {type: string, description: "This
    string provides forward-compatibility with future extensions ..."} ]`, so an
    unlisted value is explicitly permitted by the schema. Checking enums would
    be wrong.
  - Unknown/extra body fields. TS 29.500 clause 5.2.7.2: "If a received HTTP
    request contains unknown IEs ... the NF may discard such IEs and shall
    process the rest of the request message." Vendor extensions are legal.
  - The smContextStatusNotification callback body. Its target URI is chosen by
    the AMF ('{$request.body#/smContextStatusUri}'), so SMF -> AMF requests on
    this reference point cannot be identified from path alone, and TS 23.501
    clause 4.2.7 ("N11: Reference point between the AMF and the SMF") places
    other AMF-produced traffic on the same reference point. Nothing is asserted
    about bodies travelling towards the AMF.
  - Anything needing a threshold or history: request rates, repetition,
    sequence/ordering of operations, session lifetime. Those are not this
    layer's to write.
""".strip()
