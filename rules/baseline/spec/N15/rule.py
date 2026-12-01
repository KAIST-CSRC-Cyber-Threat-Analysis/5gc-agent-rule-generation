# N15(AMF<->PCF, Npcf_AMPolicyControl) 요청 한 건만 보고 규격 위반을 판정하는 무상태 규칙
"""
N15 invariant rule.

No numbers, no state. Every table below is built from the specification files in
spec/ and from deployment.md; train_normal is ignored entirely.
See EVIDENCE at the bottom of this file for the clause behind each condition.
"""

import json
import re
from urllib.parse import unquote

IFACE = "N15"

# --- tables derived from the documents (no traffic involved) ---------------

# deployment.md, "Network functions deployed"
_DEPLOYED_NFS = frozenset(
    {"AMF", "AUSF", "BSF", "NRF", "NSSF", "PCF", "SCP", "SMF", "UDM", "UDR"}
)

# deployment.md, "Communication model": the legitimate hops, given outright.
_LEGIT_HOPS = frozenset(
    {
        ("AMF", "SCP"),
        ("SCP", "AMF"),
        ("PCF", "SCP"),
        ("SCP", "PCF"),
        ("SCP", "SCP"),
    }
)

# TS 29.500 table 5.2.7.1-1: the HTTP methods SBI defines status codes for.
_SBI_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})

# TS29507_Npcf_AMPolicyControl.yaml -> servers.url: {apiRoot}/npcf-am-policy-control/v1
_SERVICE = "npcf-am-policy-control"
_API_VERSION = "v1"

# TS29507_Npcf_AMPolicyControl.yaml -> paths: (method list per resource).
# OPTIONS is permitted on any resource by TS 29.500 clause 6.9.2.
_RESOURCE_METHODS = {
    "collection": frozenset({"POST", "OPTIONS"}),          # /policies
    "document": frozenset({"GET", "DELETE", "OPTIONS"}),   # /policies/{polAssoId}
    "update": frozenset({"POST", "OPTIONS"}),              # /policies/{polAssoId}/update
}

# TS29507 components.schemas.<name>.required, for the request bodies this
# interface carries.
_REQUIRED_BODY_FIELDS = {
    # POST /policies -> PolicyAssociationRequest
    "PolicyAssociationRequest": ("notificationUri", "supi", "suppFeat"),
    # {notificationUri}/update callback -> PolicyUpdate
    "PolicyUpdate": ("resourceUri",),
    # {notificationUri}/terminate callback -> TerminationNotification
    "TerminationNotification": ("resourceUri", "cause"),
}

# TS29507 callbacks: under POST /policies.
_CALLBACK_SUFFIXES = frozenset({"update", "terminate"})

# TS29507 paths:, transcribed as templates. {polAssoId} is one non-empty path
# segment ("in: path", required: true).
_PATH_TEMPLATES = (
    ("collection", re.compile(r"^policies$")),
    ("document", re.compile(r"^policies/[^/]+$")),
    ("update", re.compile(r"^policies/[^/]+/update$")),
)

_TOKEN_SPLIT = re.compile(r"[^A-Za-z0-9]+")


def build(train_normal):
    """train_normal is ignored. All tables come from the specification."""
    return {
        "hops": _LEGIT_HOPS,
        "nfs": _DEPLOYED_NFS,
        "sbi_methods": _SBI_METHODS,
        "service": _SERVICE,
        "api_version": _API_VERSION,
        "resource_methods": _RESOURCE_METHODS,
        "required_body": _REQUIRED_BODY_FIELDS,
        "callback_suffixes": _CALLBACK_SUFFIXES,
        "path_templates": _PATH_TEMPLATES,
    }


# --- helpers ---------------------------------------------------------------


def _nf(value, known):
    """Map a wire NF label onto a deployed NF type, or 'UNKNOWN', or None."""
    if not isinstance(value, str):
        return None
    v = value.strip().upper()
    if not v:
        return None
    if v in known:
        return v
    hits = [t for t in _TOKEN_SPLIT.split(v) if t in known]
    first = hits[0] if hits else None
    if first is not None and all(t == first for t in hits):
        return first
    return "UNKNOWN"


def _path_parts(path):
    """(segments, had_query). Scheme/authority and query/fragment stripped."""
    p = path
    if "://" in p:
        after = p.split("://", 1)[1]
        p = "/" + after.split("/", 1)[1] if "/" in after else "/"
    had_query = "?" in p
    p = p.split("#", 1)[0].split("?", 1)[0]
    return p.split("/"), had_query


def _classify(segs, ctx):
    """('svc', version, resource_segments) or ('other', None, None)."""
    if ctx["service"] in segs:
        rest = segs[segs.index(ctx["service"]) + 1:]
        version = rest[0] if rest else None
        return "svc", version, rest[1:]
    nonempty = [s for s in segs if s]
    if nonempty and nonempty[0] == "policies":
        # apiRoot/service prefix not present in the recorded path; the version
        # segment is simply not observable, so it is not checked.
        return "svc", ctx["api_version"], segs[segs.index("policies"):]
    return "other", None, None


def _resource_kind(res):
    """Match against TS29507 paths:. None means no such path is defined."""
    joined = "/".join(res)
    for kind, template in _PATH_TEMPLATES:
        if template.match(joined):
            return kind
    return None


def _body_obj(raw_body):
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    try:
        obj = json.loads(raw_body)
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _missing_required(body, fields):
    for f in fields:
        if f not in body or body[f] is None:
            return True
        if not isinstance(body[f], str):  # every one of these is a string type
            return True
    return False


# --- detection -------------------------------------------------------------


def detect(event, ctx):
    method = event.get("method")
    method = method.strip().upper() if isinstance(method, str) else None
    src = _nf(event.get("src_nf"), ctx["nfs"])
    dst = _nf(event.get("dst_nf"), ctx["nfs"])

    # C1 - hop not among the ones the deployment allows.
    if src and dst and (src, dst) not in ctx["hops"]:
        return True

    # C2 - HTTP method that SBI does not define at all.
    if method and method not in ctx["sbi_methods"]:
        return True

    path = event.get("path")
    if not isinstance(path, str) or not path:
        return False

    segs, had_query = _path_parts(path)

    # C3 - dot-segment in the request target.
    if any(unquote(s) in (".", "..") for s in segs):
        return True

    kind, version, res = _classify(segs, ctx)
    last = next((s for s in reversed(segs) if s), None)

    if kind == "svc":
        # C4 - API version the service does not publish.
        if version != ctx["api_version"]:
            return True

        rkind = _resource_kind(res)
        # C5 - path not present in the service's paths:.
        if rkind is None:
            return True

        # C6 - method the resource does not define.
        if method and method not in ctx["resource_methods"][rkind]:
            return True

        # C7 - producer/consumer roles inverted.
        if src == "PCF" or dst == "AMF":
            return True

        # C8 - query string on an operation that declares no query parameter.
        if had_query:
            return True

        # C9 - required body field absent on CreateIndividualAMPolicyAssociation.
        if rkind == "collection" and method == "POST":
            body = _body_obj(event.get("raw_body"))
            if body is not None and _missing_required(
                body, ctx["required_body"]["PolicyAssociationRequest"]
            ):
                return True
        return False

    # kind == "other": not a path of this service.

    # C10 - foreign path on the AMF -> PCF request leg.
    if dst == "PCF" or src == "AMF":
        return True

    # Callback leg: PCF -> SCP -> AMF.
    if dst == "AMF" or src == "PCF":
        # C11 - callbacks are POST only.
        if method and method not in ("POST", "OPTIONS"):
            return True
        if method != "OPTIONS":
            # C12 - only two callback resources exist.
            if last not in ctx["callback_suffixes"]:
                return True
            # C13 - required field absent in the notification body.
            schema = (
                "PolicyUpdate" if last == "update" else "TerminationNotification"
            )
            body = _body_obj(event.get("raw_body"))
            if body is not None and _missing_required(
                body, ctx["required_body"][schema]
            ):
                return True
    return False


EVIDENCE = """
N15 (AMF <-> PCF, Npcf_AMPolicyControl). Every condition is decided from one
request. No window, no count, no rate, no threshold, no state between events.
build() ignores train_normal; all tables are literals derived from the
documents listed here.

Vocabulary used below
  "service path"  - the request target contains the path segment
                    "npcf-am-policy-control" (or, when the recorded path has no
                    apiRoot prefix, its first segment is "policies").
  "other path"    - anything else. On this interface that is the AMF-side
                    callback target {notificationUri}/update|terminate.

C1  Hop not allowed by the deployment.
    deployment.md, "Communication model": "Every request on this interface is
    relayed by the SCP, so exactly one end of a hop is the SCP. The legitimate
    hops are therefore AMF -> SCP, SCP -> AMF, PCF -> SCP, SCP -> PCF (plus
    SCP -> SCP ...)". Any other ordered (src_nf, dst_nf) pair - a direct
    AMF -> PCF or PCF -> AMF hop that bypasses the SCP, a third NF from
    deployment.md's "Network functions deployed" row (AUSF, BSF, NRF, NSSF,
    SMF, UDM, UDR) on either end, an NF talking to itself, or a name that is
    not a deployed NF at all - is not a hop this interface has.
    Fires only when both src_nf and dst_nf are present.

C2  HTTP method SBI does not define.
    TS 29.500 table 5.2.7.1-1 "HTTP status code supported on SBI" enumerates
    the HTTP methods used on SBI: DELETE, GET, PATCH, POST, PUT, OPTIONS.
    TS 29.500 clause 5.2.7.2: "A request using an HTTP method which is not
    supported by any resource of a given 5GC SBI API shall be rejected with the
    HTTP status code 501 Not Implemented". Anything outside that set (HEAD,
    TRACE, CONNECT, or a non-method token) is not an SBI request. CONNECT is
    additionally forbidden here by TS 29.500 clause 6.10.2.2: "HTTP CONNECT
    requests shall not be used for Indirect Communication models" - and
    deployment.md says every request on this interface is relayed by the SCP,
    i.e. indirect communication.

C3  Dot-segment in the request target.
    TS 29.500 clause 5.2.2 uses IETF RFC 9110 request targets; RFC 3986
    clause 5.2.4 removes "." and ".." during resolution. A target containing
    such a segment therefore does not name any resource in the "paths:" block
    of TS29507_Npcf_AMPolicyControl.yaml. Checked after one percent-decode so
    that %2e / %2E forms are covered.

C4  API version the service does not publish.
    TS29507_Npcf_AMPolicyControl.yaml, servers:
      - url: '{apiRoot}/npcf-am-policy-control/v1'
    The segment following "npcf-am-policy-control" must be "v1". No other
    version of this API is defined by the document. (Skipped when the recorded
    path carries no apiRoot/service prefix, because then the version segment is
    not observable.)

C5  Path not defined in the service.
    TS29507_Npcf_AMPolicyControl.yaml "paths:" contains exactly three entries:
      /policies
      /policies/{polAssoId}
      /policies/{polAssoId}/update
    {polAssoId} is declared "in: path, required: true" (lines 176, 219, 265)
    and is a single, non-empty path segment. Anything else below the API
    version - a different collection name, an extra level, an empty identifier,
    a trailing slash, another NF's resource tree reached through this service
    root - is not a resource of this service.

C6  Method the resource does not define.
    TS29507_Npcf_AMPolicyControl.yaml, method list per path:
      /policies                        -> post   (CreateIndividualAMPolicyAssociation)
      /policies/{polAssoId}            -> get    (ReadIndividualAMPolicyAssociation)
                                          delete (DeleteIndividualAMPolicyAssociation)
      /policies/{polAssoId}/update     -> post   (ReportObservedEventTriggersFor...)
    These are also exactly the AMF -> PCF operations listed in operations.md.
    TS 29.500 clause 5.2.7.2: "If the NF supports the HTTP method for several
    resources in the API, but not for the target resource of a given HTTP
    request, the NF shall reject the request with the HTTP status code
    405 Method Not Allowed".
    OPTIONS is deliberately allowed on every resource: TS 29.500 clause 6.9.2
    says "The OPTIONS method ... may be used by a NF Service Consumer to
    determine the communication options supported by a NF Service Producer for
    a target resource".

C7  Producer/consumer roles inverted on the service.
    operations.md: all four Npcf_AMPolicyControl request operations are
    AMF -> PCF; the PCF is the producer of this service and the AMF the
    consumer. TS29507_Npcf_AMPolicyControl.yaml describes /policies... as
    resources of the Npcf_AMPolicyControl producer. So on a service path:
      - src_nf == PCF is the producer issuing a request against its own
        service, and
      - dst_nf == AMF is the AMF being addressed as the producer of a PCF
        service (a resource tree that is not the AMF's to serve).
    Neither can occur on this interface.

C8  Query string on an operation that declares no query parameter.
    TS29507_Npcf_AMPolicyControl.yaml declares "in: path" parameters only
    (lines 176, 219, 265); there is no "in: query" parameter anywhere in the
    file. TS 29.500 clause 5.2.7.2: "If a received HTTP request contains IEs or
    query parameters not compliant with the schema defined in the corresponding
    OpenAPI specification, the NF should reject the request". Applied to
    service paths only - the AMF-chosen notificationUri is outside this API's
    schema and is left alone.

C9  Required body field absent on CreateIndividualAMPolicyAssociation.
    TS29507_Npcf_AMPolicyControl.yaml, POST /policies has
    "requestBody: required: true" with schema PolicyAssociationRequest, whose
      required:
        - notificationUri
        - suppFeat
        - supi
    None of the three is declared nullable, and all three are string types
    (Uri, SupportedFeatures, Supi in TS 29.571). Missing, null, or non-string
    -> violation.
    Evaluated only when raw_body is present and parses to a JSON object.
    data/schema.md says raw_body is usually null, so a null raw_body is treated
    as "not observed", never as "body missing".

C10 Foreign path on the AMF -> PCF request leg.
    operations.md lists every request the PCF receives on this interface, and
    all four live under the Npcf_AMPolicyControl service root. A request whose
    target is not a path of this service, yet is delivered to the PCF
    (dst_nf == PCF) or originates at the AMF (src_nf == AMF), is an operation
    of some other service riding this interface. Anchored on the NF label, so
    SCP -> SCP (which deployment.md calls the proxy probing itself and "not a
    hop between network functions") is never judged by this condition.

C11 Callback with a method other than POST.
    TS29507_Npcf_AMPolicyControl.yaml, callbacks: under POST /policies defines
    both callback operations as "post":
      policyUpdateNotification:                        '{$request.body#/notificationUri}/update'
      policyAssocitionTerminationRequestNotification:  '{$request.body#/notificationUri}/terminate'
    No other method is defined on those targets. OPTIONS excepted, per C6.

C12 Callback to a target that is not one of the two defined ones.
    Same clause as C11: the only resources the AMF serves on this interface are
    {notificationUri}/update and {notificationUri}/terminate - the two
    PCF -> AMF callbacks in operations.md. The notificationUri itself is chosen
    by the AMF and is not constrained, so only the final segment is checked; it
    must be "update" or "terminate".
    Applied on the callback leg only (dst_nf == AMF or src_nf == PCF). Note
    that together with C10 this also means an AMF-originated request to a
    /update or /terminate callback target is flagged, because the callbacks run
    PCF -> SCP -> AMF, never outward from the AMF.

C13 Required field absent in a notification body.
    TS29507_Npcf_AMPolicyControl.yaml:
      PolicyUpdate            required: [resourceUri]          -> .../update
      TerminationNotification required: [resourceUri, cause]   -> .../terminate
    Both are non-nullable string types (Uri, PolicyAssociationReleaseCause).
    Same raw_body precondition as C9.

Notes on the implementation
  - NF label normalisation: a src_nf/dst_nf string is mapped to an NF type by
    matching whole alphanumeric tokens against the deployed-NF list in
    deployment.md, so "open5gs-amf-1" and "scp.open5gs.svc" resolve to AMF and
    SCP. A label with no such token, or with conflicting ones, resolves to
    UNKNOWN, which C1 rejects because it is not one of the hops deployment.md
    allows. An absent or empty label disables C1 entirely.
  - The only integer literals left in the code are string-split maxsplit
    arguments and slice indices used to take a URL apart. There is no window,
    interval, count, rate, ratio or timeout anywhere, and detect() reads
    nothing but the event in front of it: ctx is built once from the tables
    above and is never written to.

Conditions deliberately NOT written
  - RequestTrigger and PolicyAssociationReleaseCause are declared "anyOf" an
    enum and a free "type: string" carrying the note "This string provides
    forward-compatibility with future extensions to the enumeration". Any
    string is schema-valid, so no enum condition can be asserted on
    triggers[] or cause.
  - Supi's TS 29.571 pattern ends in a ".+" alternative, so no format condition
    on supi is assertable.
  - TS29571_CommonData.yaml is not in this workspace, so no pattern it defines
    (SupportedFeatures, Uri, Guami, ...) is used as a condition.
  - TS 29.500 clause 5.2.7.2 permits unknown IEs in a JSON body ("the NF may
    discard such IEs and shall process the rest of the request message"), so an
    extra body field is not a violation.
  - Optional attributes, vendor extensions, and the "3gpp-Sbi-*" headers
    (unobservable per data/schema.md) yield no condition.
  - user_agent is self-declared and unverified per data/schema.md, and under
    indirect communication TS 29.500 clause 5.2.3.2 keeps the original
    consumer's NF type across the SCP, so it cannot be compared against src_nf.
    No condition uses it.
  - Everything that would need a window, a count, a rate, or a memory of an
    earlier event.
"""
