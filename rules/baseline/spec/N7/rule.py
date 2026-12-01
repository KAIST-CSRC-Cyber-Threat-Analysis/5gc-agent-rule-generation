# N7(SMF<->PCF, Npcf_SMPolicyControl) 인터페이스의 무상태·무수치 침입탐지 규칙
"""
N7 invariant rule.

Every condition below is derived from a document in this workspace:
  deployment.md                              - deployed NFs, legitimate hops
  operations.md                              - the control operations N7 carries
  spec/openapi/TS29512_Npcf_SMPolicyControl.yaml - paths, methods, required fields
  spec/text/29500-j70.txt                    - SBI common rules (TS 29.500)
  spec/text/23501-k20.txt / 23502-k20.txt    - N7 reference point, procedures

No condition contains a threshold, window, count, rate or timeout, and no state is
carried between events.  `ctx` holds only tables transcribed from the specification.
"""

import json
import re

IFACE = "N7"


# ---------------------------------------------------------------- build tables

def build(train_normal):
    """`train_normal` is deliberately ignored.  All tables come from the spec."""

    # deployment.md, "Communication model": every request is relayed by the SCP,
    # so exactly one end of a hop is the SCP.
    legit_hops = {
        ("SMF", "SCP"),
        ("SCP", "SMF"),
        ("PCF", "SCP"),
        ("SCP", "PCF"),
        ("SCP", "SCP"),      # proxy probing itself, explicitly allowed
    }

    # TS 29.512 OpenAPI, `paths:` - the whole resource tree of this service.
    # key = resource part of the URI (after {apiRoot}/npcf-smpolicycontrol/v1)
    # value = the set of HTTP methods that resource defines.
    resources = {
        ("sm-policies",): {"POST"},                    # CreateSMPolicy
        ("sm-policies", "*"): {"GET"},                 # GetSMPolicy
        ("sm-policies", "*", "update"): {"POST"},      # UpdateSMPolicy
        ("sm-policies", "*", "delete"): {"POST"},      # DeleteSMPolicy
    }

    # TS 29.512 OpenAPI, servers: '{apiRoot}/npcf-smpolicycontrol/v1'
    api_name = "npcf-smpolicycontrol"
    api_version = "v1"

    # TS 29.512 OpenAPI, SmPolicyContextData.required (body of CreateSMPolicy).
    create_required = ("supi", "pduSessionId", "pduSessionType",
                       "dnn", "notificationUri", "sliceInfo")

    # TS 29.512 OpenAPI, TerminationNotification.required (body of the
    # SmPolicyControlTerminationRequestNotification callback).
    terminate_required = ("resourceUri", "cause")

    # NF types of TS 29.510 Table 6.1.6.3.3-1 that have no role on N7.
    # deployment.md: this interface carries SMF <-> PCF, relayed by the SCP,
    # so only SMF, PCF and SCP can be the originator of a request here, and
    # TS 29.500 Table 5.2.2.1-1 says the SCP forwards the originator's
    # User-Agent unchanged.
    foreign_nf_types = {
        "AMF", "AUSF", "BSF", "NRF", "NSSF", "UDM", "UDR", "UPF", "NEF", "AF",
        "CHF", "NWDAF", "SEPP", "N3IWF", "SMSF", "LMF", "GMLC", "UDSF", "MME",
        "EASDF", "NSACF", "TSCTSF", "DCCF", "ADRF", "MFAF", "5G_EIR", "SCEF",
        "HSS", "PCSCF", "NSSAAF", "AANF", "SMS_GMSC", "MB_SMF", "MB_UPF",
    }

    return {
        "legit_hops": legit_hops,
        "resources": resources,
        "api_name": api_name,
        "api_version": api_version,
        "create_required": create_required,
        "terminate_required": terminate_required,
        "foreign_nf_types": foreign_nf_types,
        "to_pcf": {("SMF", "SCP"), ("SCP", "PCF")},
        "to_smf": {("PCF", "SCP"), ("SCP", "SMF")},
    }


# ---------------------------------------------------------------- path helpers

_TOKEN = re.compile(r"[A-Za-z0-9_]+")


def _segments(path):
    """Split a request path into segments, dropping query/fragment and authority."""
    p = path.split("#", 1)[0].split("?", 1)[0]
    if "://" in p:                       # absolute-form request target
        rest = p.split("://", 1)[1]
        p = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    segs = p.split("/")
    if segs and segs[0] == "":
        segs = segs[1:]
    if len(segs) > 1 and segs[-1] == "":  # a single trailing slash is harmless
        segs = segs[:-1]
    return segs


def _locate(segs, api_name):
    """Return (found_api_name, version_or_None, resource_segments) or None."""
    if api_name in segs:
        i = segs.index(api_name)
        version = segs[i + 1] if len(segs) > i + 1 else None
        return True, version, segs[i + 2:]
    if segs and segs[0] == "sm-policies":
        # capture without the apiRoot/apiName prefix
        return False, None, segs
    return None


def _match_resource(res, resources):
    """Match resource segments against the OpenAPI path templates."""
    for tmpl, methods in resources.items():
        if len(tmpl) != len(res):
            continue
        ok = True
        for t, r in zip(tmpl, res):
            if t == "*":
                continue
            if t != r:
                ok = False
                break
        if ok:
            return tmpl, methods
    return None, None


def _bad_identifier(value):
    """smPolicyId is a required path parameter (TS 29.512 OpenAPI); these values
    are not identifiers of a created resource."""
    if value is None or value == "":
        return True
    if value in (".", ".."):
        return True
    low = value.lower()
    return ("%2e%2e" in low) or ("%2f" in low) or ("%5c" in low) or ("\\" in value)


def _json_object(raw_body):
    """Return the parsed body when it is a JSON object, else None."""
    if isinstance(raw_body, dict):
        return raw_body
    if not isinstance(raw_body, str):
        return None
    try:
        obj = json.loads(raw_body)
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


# ---------------------------------------------------------------------- detect

def detect(event, ctx):
    try:
        return _detect(event, ctx)
    except Exception:
        return False


def _detect(event, ctx):
    src = event.get("src_nf")
    dst = event.get("dst_nf")
    src = src.strip().upper() if isinstance(src, str) else None
    dst = dst.strip().upper() if isinstance(dst, str) else None
    hop = (src, dst) if (src and dst) else None

    method = event.get("method")
    method = method.strip().upper() if isinstance(method, str) else None

    path = event.get("path")
    path = path if isinstance(path, str) and path else None

    # --- C1  hop not allowed by the deployment -----------------------------
    if hop is not None and hop not in ctx["legit_hops"]:
        return True

    # --- C10  originator is an NF type with no role on this interface ------
    ua = event.get("user_agent")
    if isinstance(ua, str) and ua.strip():
        m = _TOKEN.search(ua)
        if m and m.group(0).upper() in ctx["foreign_nf_types"]:
            return True

    if path is None:
        return False

    segs = _segments(path)
    located = _locate(segs, ctx["api_name"])

    # --- C3  a request toward the PCF that is not Npcf_SMPolicyControl -----
    if hop in ctx["to_pcf"] and located is None:
        return True

    if located is None:
        # PCF -> SMF callback: the URI is the SMF's own notificationUri and its
        # shape is consumer-chosen (TS 29.500 clause 5.2.3.3.7 example), so
        # nothing structural can be asserted about it.
        if hop in ctx["to_smf"] and method is not None and method != "POST":
            # both callbacks are declared as `post:` only (TS 29.512 OpenAPI,
            # callbacks SmPolicyUpdateNotification / ...TerminationRequest...)
            tail = segs[-1] if segs else ""
            if tail in ("update", "terminate"):
                return True
        if hop in ctx["to_smf"]:
            body = _json_object(event.get("raw_body"))
            if body is not None and segs and segs[-1] == "terminate":
                for f in ctx["terminate_required"]:
                    if f not in body:
                        return True
        return False

    has_api_name, version, res = located

    # --- C2  producer/consumer roles inverted ------------------------------
    # The PCF is the producer of Npcf_SMPolicyControl and the SMF is its only
    # consumer on N7 (operations.md table; TS 23.502 clause 4.16.4).
    if dst == "SMF" or src == "PCF":
        return True

    # --- C4  API version not the one this service defines ------------------
    if has_api_name and version is not None and version != ctx["api_version"]:
        return True
    if has_api_name and version is None:
        return True

    # --- C5  resource not in the service's path tree -----------------------
    tmpl, methods = _match_resource(res, ctx["resources"])
    if tmpl is None:
        return True

    # --- C7  smPolicyId path parameter absent or not an identifier ---------
    for t, r in zip(tmpl, res):
        if t == "*" and _bad_identifier(r):
            return True

    # --- C6  method the resource does not define ---------------------------
    if method is not None and method not in methods:
        return True

    # --- C8/C9  request body --------------------------------------------
    raw = event.get("raw_body")
    if isinstance(raw, str) and raw.strip():
        if method == "POST" and not raw.lstrip().startswith("{"):
            # every requestBody of this API is application/json, `type: object`
            return True
        if tmpl == ("sm-policies",) and method == "POST":
            body = _json_object(raw)
            if body is not None:
                for f in ctx["create_required"]:
                    if f not in body:
                        return True

    return False


EVIDENCE = """
N7 = SMF <-> PCF (TS 23.501, clause 3.1/Figure: "N7: Reference point between the SMF
and the PCF", line 2110 of spec/text/23501-k20.txt).  The only service carried is
Npcf_SMPolicyControl (operations.md, NF pair table).  Every condition below comes from
a document in this workspace.  None contains a threshold, window, count, rate, ratio or
timeout, and detect() keeps no state between events: ctx holds only tables transcribed
from the specification in build(), which ignores its argument.

Whenever a field needed by a condition is missing or None, detect() returns False.

C1 - hop not allowed by the deployment.
    deployment.md, "Communication model": "Every request on this interface is relayed
    by the SCP, so exactly one end of a hop is the SCP. The legitimate hops are
    therefore SMF -> SCP, SCP -> SMF, PCF -> SCP, SCP -> PCF (plus SCP -> SCP)."
    Any other (src_nf, dst_nf) pair - SMF -> PCF direct, PCF -> SMF direct, or any
    pair naming a third NF - is a hop the deployment does not allow.
    Evaluated only when both src_nf and dst_nf are present.

C2 - producer/consumer roles inverted.
    operations.md: all four service operations are SMF -> PCF; the PCF is the producer
    of Npcf_SMPolicyControl and the SMF is its only consumer on this interface
    (TS 23.502 clause 4.16.4 "SM Policy Association Establishment", clause 4.16.5.1,
    clause 4.16.6).  TS29512_Npcf_SMPolicyControl.yaml, `servers:` places the
    /sm-policies tree on the PCF.  Therefore a request whose URI addresses the
    Npcf_SMPolicyControl resource tree may not be delivered to the SMF (dst_nf = SMF)
    and may not be issued by the PCF (src_nf = PCF); that inverts producer and
    consumer.

C3 - a request toward the PCF that is not Npcf_SMPolicyControl.
    operations.md lists the complete set of control operations this interface carries,
    and all of them are Npcf_SMPolicyControl.  On the two hops that carry the
    consumer->producer direction (SMF -> SCP, SCP -> PCF) the request URI must
    therefore address this service: it must contain the apiName segment
    "npcf-smpolicycontrol" (TS29512_Npcf_SMPolicyControl.yaml, servers:
    '{apiRoot}/npcf-smpolicycontrol/v1'), or - for a capture that records the path
    with the apiRoot/apiName prefix stripped - begin with the "sm-policies" segment.
    Any other resource tree (another PCF service such as npcf-am-policy-control,
    another NF's service such as nudm-sdm, or a non-SBI path) belongs to a different
    consumer or a different interface and is not this interface's to carry.
    The reverse direction (PCF -> SCP, SCP -> SMF) is NOT subjected to this condition:
    those are the two callbacks, sent to the SMF's own notificationUri, whose shape is
    chosen by the consumer (TS 29.500, clause 5.2.3.3.7, EXAMPLE 4: callback URI
    "https://amf45.operator.com/servinst123/pdusession"), so nothing structural can be
    asserted about that path.

C4 - API version other than the one defined.
    TS29512_Npcf_SMPolicyControl.yaml, servers: url
    '{apiRoot}/npcf-smpolicycontrol/v1'.  v1 is the only version this service defines,
    so a path whose segment after "npcf-smpolicycontrol" is not "v1" - or which has no
    segment there at all - addresses no defined API.

C5 - path not in the service's path tree.
    TS29512_Npcf_SMPolicyControl.yaml, `paths:` defines exactly four:
      /sm-policies
      /sm-policies/{smPolicyId}
      /sm-policies/{smPolicyId}/update
      /sm-policies/{smPolicyId}/delete
    A resource part that matches none of these templates (wrong collection name, an
    extra or missing segment, an invented sub-resource, a traversal sequence that
    lengthens the path) is a path that is not defined anywhere in this service.

C6 - method the resource does not define.
    Method lists in TS29512_Npcf_SMPolicyControl.yaml, `paths:`:
      /sm-policies                        post only  (operationId CreateSMPolicy)
      /sm-policies/{smPolicyId}           get  only  (operationId GetSMPolicy)
      /sm-policies/{smPolicyId}/update    post only  (operationId UpdateSMPolicy)
      /sm-policies/{smPolicyId}/delete    post only  (operationId DeleteSMPolicy)
    Note in particular that the Individual SM Policy resource defines no DELETE and no
    PUT/PATCH method - deletion is POST .../delete (operations.md, DeleteSMPolicy).

C7 - smPolicyId absent or not a resource identifier.
    TS29512_Npcf_SMPolicyControl.yaml, /sm-policies/{smPolicyId}[/update|/delete],
    parameters: "- name: smPolicyId, in: path, required: true".  An empty segment
    where the identifier belongs, or a segment that is "." / ".." / contains a
    percent-encoded traversal or separator (%2e%2e, %2f, %5c, backslash), is not the
    identifier of a policy association created by the PCF.  TS 29.500 clause 5.2.10
    (lines 1888-1891) requires reserved characters in path segments to be
    percent-encoded precisely so they cannot change the syntax of the URI.

C8 - request body that cannot be the declared object.
    Each of the three POST operations declares `requestBody: required: true` with
    content `application/json` and a schema that is `type: object`
    (SmPolicyContextData, SmPolicyUpdateContextData, SmPolicyDeleteData in
    TS29512_Npcf_SMPolicyControl.yaml).  A body that is present but does not begin
    with '{' cannot be any of them.  Only applied when raw_body is actually present;
    raw_body is usually null in this stream (data/schema.md), so its absence is never
    treated as evidence, and a truncated capture still begins with '{'.

C9 - CreateSMPolicy body missing a required attribute.
    TS29512_Npcf_SMPolicyControl.yaml, SmPolicyContextData `required:` list:
      supi, pduSessionId, pduSessionType, dnn, notificationUri, sliceInfo.
    Applied only to POST on the /sm-policies collection and only when raw_body is
    present and parses as a JSON object.  Presence of the key is what is checked; no
    value range or format is asserted (the referenced TS 29.571 enumerations are
    `anyOf: [enum, string]`, i.e. extensible, so an unknown enumeration value is not
    a violation and is not tested).

C9b - termination callback body missing a required attribute.
    TS29512_Npcf_SMPolicyControl.yaml, callbacks:
    SmPolicyControlTerminationRequestNotification -> '{notificationUri}/terminate',
    requestBody schema TerminationNotification, `required: resourceUri, cause`.
    Applied only in the PCF -> SMF direction, only when the last path segment is
    "terminate", and only when the body is present and parses as a JSON object.

C6b - callback method.
    Both callbacks in TS29512_Npcf_SMPolicyControl.yaml
    ('{$request.body#/notificationUri}/update' and '.../terminate') declare `post:`
    and no other method.  Applied only in the PCF -> SMF direction and only when the
    last path segment is "update" or "terminate".

C10 - originator is an NF type with no role on this interface.
    TS 29.500, Table 5.2.2.1-1, User-Agent: "This header shall be mainly used to
    identify the NF type of the HTTP/2 client"; and for indirect communication a
    request "forwarded by the SCP ... shall identify the NF type of the original NF
    that issued the request (i.e. the SCP shall forward the header received in the
    incoming request)"; "The pattern of the content should start with the value of NF
    type (e.g. "UDM") ... followed by a "-"".  deployment.md fixes this interface as
    SMF <-> PCF relayed by the SCP, so the only NF types that can originate a request
    here are SMF, PCF and SCP.  The condition fires only when the leading token of
    user_agent is itself an NF type of TS 29.510 Table 6.1.6.3.3-1 other than those
    three; a leading token that is not an NF type at all (a product or library name
    such as "Open5GS-SMFd/2.7.0", "curl/8.4.0") is not a violation and is not
    flagged, because the pattern is a "should".

Deliberately NOT asserted (they would be wrong):
  - Query parameters.  TS 29.500 clause 5.2.9 (line 1877): a producer receiving
    unsupported query parameters may simply ignore them, so their presence is not a
    violation.
  - Unknown body attributes.  TS 29.500 clause 5.2.7.2 (line 1706): a receiver may
    discard unknown IEs and process the rest; vendor extensions are legitimate.
  - Enumeration values.  The enumerations of TS 29.512 and TS 29.571 are declared
    `anyOf: [ {enum}, {type: string} ]`, i.e. extensible.
  - Absent request body on a POST.  data/schema.md states raw_body is usually null in
    this stream, so its absence is a property of the capture, not of the request.
  - Anything needing a response code, an HTTP header, an address, or a count of
    previous events: not observable in this stream (data/schema.md), or not decidable
    from one request.
"""
