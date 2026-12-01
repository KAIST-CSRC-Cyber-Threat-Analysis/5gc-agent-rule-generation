# N36(PCF<->UDR, Nudr_DataRepository) 단일 요청 불변조건 규칙 - 숫자/상태 없이 규격만으로 판정한다
"""
N36 stateless, numberless invariant rule.

Every table below is built in code from the documents in this workspace:
  spec/openapi/TS29504_Nudr_DR.yaml   (Nudr_DataRepository API, paths: / servers:)
  spec/openapi/TS29519_Policy_Data.yaml (policy-data resources, methods, required:)
  spec/text/23501-k20.txt             (TS 23.501 - UDR data sets per consumer)
  spec/text/29500-j70.txt             (TS 29.500 - SBI method handling, OPTIONS)
  deployment.md                       (the legitimate hops)
  operations.md                       (the operations this interface carries)

No window, no count, no rate, no threshold, no memory between events.
build() ignores train_normal entirely.
"""

import json
import re

IFACE = "N36"


# ---------------------------------------------------------------------------
# Tables from the specification
# ---------------------------------------------------------------------------

# deployment.md, "Communication model": every request is relayed by the SCP, so
# exactly one end of a hop is the SCP.
LEGIT_HOPS = frozenset([
    ("PCF", "SCP"),
    ("SCP", "PCF"),
    ("UDR", "SCP"),
    ("SCP", "UDR"),
    ("SCP", "SCP"),   # the proxy probing itself
])

# TS 29.504 OpenAPI `paths:` - the top-level data sets of Nudr_DataRepository.
# TS 23.501 clause 4.2.5 assigns them to consumers.
DATASETS = frozenset([
    "subscription-data",
    "policy-data",
    "application-data",
    "exposure-data",
    "aiot-data",
    "data-restoration-events",
])

# TS 23.501 clause 4.2.5 (".. subscription data and policy data by UDM and PCF,
# structured data for exposure and application data .. by the NEF, Ambient IoT
# data by ADM") and clause 6.3.9 (".. PCF/SCP selects a UDR that contains Policy
# Data and/or Application Data").  policy-data and application-data are therefore
# NOT listed here; these three belong to other consumers only.
FOREIGN_DATASETS = frozenset([
    "subscription-data",   # UDM / AUSF
    "exposure-data",       # NEF
    "aiot-data",           # ADM
])

# TS 29.519 OpenAPI `paths:` - every policy-data resource and the methods it
# defines.  Union with the policy-data entries of the TS 29.504 `paths:` list
# (which is a subset of these).
POLICY_DATA_PATHS = {
    "/policy-data/ues/{ueId}":                          ("GET",),
    "/policy-data/ues/{ueId}/am-data":                  ("GET", "PATCH"),
    "/policy-data/ues/{ueId}/ue-policy-set":            ("GET", "PUT", "PATCH"),
    "/policy-data/ues/{ueId}/sm-data":                  ("GET", "PATCH"),
    "/policy-data/ues/{ueId}/sm-data/{usageMonId}":     ("GET", "PUT", "DELETE"),
    "/policy-data/ues/{ueId}/operator-specific-data":   ("GET", "PUT", "PATCH", "DELETE"),
    "/policy-data/sponsor-connectivity-data/{sponsorId}": ("GET",),
    "/policy-data/bdt-data":                            ("GET",),
    "/policy-data/bdt-data/{bdtReferenceId}":           ("GET", "PUT", "PATCH", "DELETE"),
    "/policy-data/subs-to-notify":                      ("GET", "POST"),
    "/policy-data/subs-to-notify/{subsId}":             ("GET", "PUT", "DELETE"),
    "/policy-data/plmns/{plmnId}/ue-policy-set":        ("GET",),
    "/policy-data/slice-control-data/{snssai}":         ("GET", "PATCH"),
    "/policy-data/mbs-session-pol-data/{polSessionId}": ("GET",),
    "/policy-data/pdtq-data":                           ("GET",),
    "/policy-data/pdtq-data/{pdtqReferenceId}":         ("GET", "PUT", "PATCH", "DELETE"),
    "/policy-data/group-control-data/{intGroupId}":     ("GET", "PATCH"),
}

# TS 29.500 clause 6.9.1: OPTIONS may be used by a NF Service Consumer on any
# target resource, so it is never a method violation even though no OpenAPI
# operation object declares it.
METHOD_CHECK_EXEMPT = frozenset(["OPTIONS"])

# TS 29.519 `required:` of the request body schema, for the full-representation
# (application/json) writes only.  PATCH bodies are merge-patch / json-patch
# documents and are partial by construction, so they are not checked.
REQUIRED_BODY_FIELDS = {
    ("POST", "/policy-data/subs-to-notify"):
        ("notificationUri", "monitoredResourceUris"),      # PolicyDataSubscription
    ("PUT", "/policy-data/subs-to-notify/{subsId}"):
        ("notificationUri", "monitoredResourceUris"),      # PolicyDataSubscription
    ("PUT", "/policy-data/ues/{ueId}/sm-data/{usageMonId}"):
        ("limitId",),                                      # UsageMonData
    ("PUT", "/policy-data/bdt-data/{bdtReferenceId}"):
        ("aspId", "transPolicy"),                          # BdtData
    ("PUT", "/policy-data/pdtq-data/{pdtqReferenceId}"):
        ("aspId", "pdtqPolicy"),                           # PdtqData
}

# TS 29.501 clause 4.4 API URI structure: {apiRoot}/{apiName}/{apiVersion}/...
# apiName of a 3GPP service API is "n<nf>-<service>".
_API_NAME_RE = re.compile(r"^n[a-z0-9]+-[a-z0-9-]+$")
_API_VERSION_RE = re.compile(r"^v\d+$")

NUDR_API_NAME = "nudr-dr"   # TS 29.504 servers: '{apiRoot}/nudr-dr/v2'


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _norm_nf(value):
    if not isinstance(value, str):
        return None
    name = value.strip().upper()
    return name or None


def _split_path(path):
    """Return (segments, had_dotdot) with RFC 3986 dot-segments removed."""
    if not isinstance(path, str) or not path:
        return None, False
    raw = path.split("?", 1)[0].split("#", 1)[0]
    if "://" in raw:                       # absolute URI - drop scheme+authority
        rest = raw.split("://", 1)[1]
        raw = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    out = []
    had_dotdot = False
    for seg in raw.split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            had_dotdot = True
            if out:
                out.pop()
            continue
        out.append(seg)
    return out, had_dotdot


def _api_name(segs):
    """apiName from {apiRoot}/{apiName}/{apiVersion}/... ; apiRoot may carry a
    deployment-specific prefix (TS 29.500 clause 6.10.4), so scan for the pair."""
    for i in range(1, len(segs)):
        if _API_VERSION_RE.match(segs[i]) and _API_NAME_RE.match(segs[i - 1]):
            return segs[i - 1], i
    return None, None


def _resource(segs):
    """The apiSpecificResourceUriPart, i.e. the part that the OpenAPI `paths:`
    templates describe.  Returns (resource_string, dataset) or (None, None)."""
    name, idx = _api_name(segs)
    if name == NUDR_API_NAME:
        rest = segs[idx + 1:]
        if rest and rest[0] in DATASETS:
            return "/" + "/".join(rest), rest[0]
        return "/" + "/".join(rest) if rest else None, None
    for i, seg in enumerate(segs):
        if seg in DATASETS:
            rest = segs[i:]
            return "/" + "/".join(rest), rest[0]
    return None, None


def _match_template(resource, templates):
    """Match a concrete resource against the OpenAPI path templates."""
    parts = [p for p in resource.split("/") if p]
    for tmpl in templates:
        tparts = [p for p in tmpl.split("/") if p]
        if len(tparts) != len(parts):
            continue
        for tp, p in zip(tparts, parts):
            if tp.startswith("{") and tp.endswith("}"):
                if p == "":
                    break
            elif tp != p:
                break
        else:
            return tmpl
    return None


def _json_object(raw_body):
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    try:
        doc = json.loads(raw_body)
    except Exception:
        return None
    return doc if isinstance(doc, dict) else None


# ---------------------------------------------------------------------------
# build / detect
# ---------------------------------------------------------------------------

def build(train_normal):
    """train_normal is ignored on purpose.  All tables come from the spec."""
    return {
        "legit_hops": LEGIT_HOPS,
        "foreign_datasets": FOREIGN_DATASETS,
        "policy_paths": POLICY_DATA_PATHS,
        "required_body": REQUIRED_BODY_FIELDS,
        "method_exempt": METHOD_CHECK_EXEMPT,
    }


def detect(event, ctx):
    if not isinstance(event, dict):
        return False

    iface = event.get("iface")
    if isinstance(iface, str) and iface.strip().upper() != IFACE:
        return False

    src = _norm_nf(event.get("src_nf"))
    dst = _norm_nf(event.get("dst_nf"))

    # C1 - hop the deployment does not allow (deployment.md, "Communication model")
    if src and dst and (src, dst) not in ctx["legit_hops"]:
        return True

    segs, had_dotdot = _split_path(event.get("path"))
    if segs is None:
        return False

    # Which way is this request going?  PCF is the Nudr_DR consumer, UDR the
    # producer (operations.md, NF pair table).
    toward_udr = (src == "PCF") or (dst == "UDR")
    toward_pcf = (src == "UDR") or (dst == "PCF")
    if toward_udr == toward_pcf:         # SCP<->SCP or unknown: cannot tell
        return False

    api, _ = _api_name(segs)
    resource, dataset = _resource(segs)

    if toward_pcf:
        # C2 - producer/consumer role inversion: the UDR is the Nudr_DR producer
        # and never issues Nudr_DR requests.  The reverse direction on N36 is
        # only the callback to the PCF's own notification URI (operations.md,
        # "역방향 콜백"; TS 29.504 callbacks:).
        if api == NUDR_API_NAME or dataset is not None:
            return True
        return False

    # ---- from here on: a request travelling towards the UDR ----

    # C3 - a service API other than Nudr_DataRepository.  N36 carries
    # Nudr_DataRepository only (operations.md 서비스 column; TS 29.504
    # servers: '{apiRoot}/nudr-dr/v2').
    if api is not None and api != NUDR_API_NAME:
        return True

    if resource is None:
        return False

    # C4 - RFC 3986 clause 5.2.4 dot-segments.  No OpenAPI path template in
    # TS 29.504 / TS 29.519 contains a "." or ".." segment, so a request written
    # this way does not name the resource its literal path suggests.
    if had_dotdot:
        return True

    # C5 - the data-restoration subscription endpoint.  TS 29.504 OpenAPI,
    # /data-restoration-events: "This is a pseudo operation, clients shall NOT
    # invoke this method!"  The subscription is made through the NRF instead.
    if resource == "/data-restoration-events":
        return True

    if dataset is None:
        return False

    # C6 - a data set belonging to another consumer.  TS 23.501 clause 4.2.5:
    # subscription data by the UDM, data for exposure by the NEF, Ambient IoT
    # data by the ADM; "Each NF Service Consumer accessing the UDR, via Nudr,
    # shall be able to add, modify, update or delete only the data it is
    # authorised to change."  operations.md scopes N36 to policy-data.
    if dataset in ctx["foreign_datasets"]:
        return True

    if dataset != "policy-data":
        return False    # application-data: TS 23.501 clause 6.3.9 allows the PCF

    # C7 - a policy-data path that TS 29.519 `paths:` does not define.
    tmpl = _match_template(resource, ctx["policy_paths"])
    if tmpl is None:
        return True

    method = event.get("method")
    if not isinstance(method, str) or not method.strip():
        return False
    method = method.strip().upper()

    # C8 - a method the resource does not define.  TS 29.500 clause 5.2.7.2:
    # a method not supported by any resource of the API -> 501; supported by the
    # API but not by the target resource -> 405.  OPTIONS is exempt
    # (TS 29.500 clause 6.9.1).
    if method not in ctx["method_exempt"] and method not in ctx["policy_paths"][tmpl]:
        return True

    # C9 - a required body field that is absent.  Only when the body was
    # actually captured and is a JSON object; raw_body is usually null and
    # absence of evidence is not evidence.
    required = ctx["required_body"].get((method, tmpl))
    if required:
        body = _json_object(event.get("raw_body"))
        if body is not None:
            for field in required:
                if field not in body:
                    return True

    return False


EVIDENCE = """
N36 = PCF <-> UDR, service Nudr_DataRepository (operations.md, NF pair table).
Every condition below is decided from one request. No window, count, rate,
threshold or carried state appears anywhere in rule.py; build() ignores
train_normal and every table is written from the documents listed per condition.
Whenever a field a condition needs is missing or null, detect() returns False.

C1  Hop not allowed by the deployment.
    Source: deployment.md, "Communication model" - "Every request on this
    interface is relayed by the SCP, so exactly one end of a hop is the SCP.
    The legitimate hops are therefore PCF -> SCP, SCP -> PCF, UDR -> SCP,
    SCP -> UDR (plus SCP -> SCP)."
    Fires when both src_nf and dst_nf are present and the ordered pair is not
    one of those five. Skipped when either end is null.

C2  Producer/consumer role inversion.
    Source: operations.md - PCF->UDR rows are the Nudr_DataRepository requests;
    the only UDR->PCF rows are "Policy Data Change Notification" and
    "DataRestorationNotification", described as 역방향 콜백. TS 29.504 OpenAPI
    defines these as `callbacks:` sent to a URI supplied by the consumer
    ('{dataRestorationCallbackUri}'), not as Nudr_DR resources.
    Fires when the request travels towards the PCF (src_nf = UDR or
    dst_nf = PCF) and the path is an Nudr_DR API path - apiName "nudr-dr"
    (TS 29.504 `servers:` url '{apiRoot}/nudr-dr/v2') or a first resource
    segment that is one of the TS 29.504 `paths:` data sets. A UDR that reads
    or writes policy-data on the PCF has inverted the roles the service defines.

C3  A service API other than Nudr_DataRepository, towards the UDR.
    Source: operations.md, 서비스 column - every operation on N36 belongs to
    Nudr_DataRepository. TS 29.504 `servers:` fixes its apiName to "nudr-dr".
    apiName/apiVersion are located by the TS 29.501 clause 4.4 URI structure
    {apiRoot}/{apiName}/{apiVersion}/..., scanning for the "n<nf>-<service>"
    + "v<digits>" pair rather than a fixed offset, because apiRoot may carry a
    deployment-specific prefix (TS 29.500 clause 6.10.4). The apiVersion number
    itself is never compared - it is not a quantity this rule may rely on.
    Fires when that apiName is present and is not "nudr-dr".

C4  Dot-segments in the path.
    Source: RFC 3986 clause 5.2.4, and the TS 29.504 / TS 29.519 `paths:`
    templates, none of which contains a "." or ".." segment. A request whose
    path must have ".." removed before it resolves does not address the
    resource its literal path names.
    Fires on a ".." segment in a request towards the UDR.

C5  The data-restoration subscription pseudo-operation.
    Source: TS 29.504 OpenAPI, path /data-restoration-events, comment directly
    under `post:` - "This is a pseudo operation, clients shall NOT invoke this
    method!"; the callback URI is "the default endpoint discovered from NRF".
    Fires on any request towards the UDR whose resource is
    /data-restoration-events.

C6  A UDR data set that belongs to a different consumer.
    Source: TS 23.501 clause 4.2.5 - "the 5G System architecture allows the
    UDM, PCF, NEF and ADM to store data in the UDR, including subscription data
    and policy data by UDM and PCF, structured data for exposure and
    application data ... by the NEF, Ambient IoT data by ADM", and "Each NF
    Service Consumer accessing the UDR, via Nudr, shall be able to add, modify,
    update or delete only the data it is authorised to change. This
    authorisation shall be performed by the UDR on a per data set and NF
    service consumer basis". TS 23.501 clause 6.2.11 repeats the split.
    operations.md scopes every N36 operation to "policy-data 하위 리소스".
    Fires on the data-set segments subscription-data (UDM/AUSF),
    exposure-data (NEF) and aiot-data (ADM) in a request towards the UDR.
    application-data is deliberately NOT included: TS 23.501 clause 6.3.9 says
    "PCF/SCP selects a UDR that contains Policy Data and/or Application Data",
    so the PCF may legitimately reach it.

C7  A policy-data path that the OpenAPI does not define.
    Source: TS 29.519 `paths:` - the seventeen /policy-data/... templates
    transcribed into POLICY_DATA_PATHS (a superset of the policy-data entries
    of the TS 29.504 `paths:` list). Matching is per path segment, with
    {ueId}, {usageMonId}, {subsId}, {bdtReferenceId}, {sponsorId}, {plmnId},
    {snssai}, {polSessionId}, {pdtqReferenceId}, {intGroupId} matching any one
    non-empty segment; their value formats are not constrained, because
    TS 29.571 VarUeId and friends admit a free-form alternative.
    Fires only inside the policy-data data set. Operator-specific *data sets*
    are left alone (TS 23.501 clause 4.2.5 NOTE 8 says they are not
    standardised); the standardised place for operator-specific policy data,
    /policy-data/ues/{ueId}/operator-specific-data, is in the table.

C8  A method the target resource does not define.
    Source: TS 29.519 `paths:`, the operation objects present under each path
    (e.g. /policy-data/ues/{ueId}/am-data defines only `get:` and `patch:`;
    /policy-data/subs-to-notify defines only `get:` and `post:`;
    /policy-data/ues/{ueId} defines only `get:`). TS 29.500 clause 5.2.7.2 -
    "A request using an HTTP method which is not supported by any resource of a
    given 5GC SBI API shall be rejected with ... 501 Not Implemented" and "If
    the NF supports the HTTP method for several resources in the API, but not
    for the target resource of a given HTTP request, the NF shall reject the
    request with ... 405 Method Not Allowed".
    OPTIONS is exempt: TS 29.500 clause 6.9.1 - "The OPTIONS method ... may be
    used by a NF Service Consumer to determine the communication options
    supported by a NF Service Producer for a target resource."
    Fires when the resource matched a template in C7 and the method is neither
    OPTIONS nor one of that template's declared operations.

C9  A required body field that is absent.
    Source: TS 29.519 `required:` lists of the request body schemas referenced
    by the application/json writes:
      PolicyDataSubscription  required: notificationUri, monitoredResourceUris
        -> POST /policy-data/subs-to-notify, PUT /policy-data/subs-to-notify/{subsId}
      UsageMonData            required: limitId
        -> PUT /policy-data/ues/{ueId}/sm-data/{usageMonId}
      BdtData                 required: aspId, transPolicy
        -> PUT /policy-data/bdt-data/{bdtReferenceId}
      PdtqData                required: aspId, pdtqPolicy
        -> PUT /policy-data/pdtq-data/{pdtqReferenceId}
    Fires only when raw_body is present and parses to a JSON object and one of
    those names is missing from it. PATCH bodies are excluded because their
    media types, application/merge-patch+json and application/json-patch+json,
    are partial documents by definition. A null raw_body never fires: data/
    schema.md says the body is usually not captured, so its absence is not
    evidence that the request carried none.

Conditions deliberately NOT written, because the documents do not forbid them:
  - Any check on apiVersion ("v1" vs "v2"). It is a number and the deployment
    is not the same release as the OpenAPI files shipped here.
  - Unknown query parameters. TS 29.519 marks every policy-data query parameter
    required: false and no document forbids extra ones.
  - PolicyDataSubset / other enum values. TS 29.519 defines PolicyDataSubset as
    an anyOf whose second branch is a free string "for forward-compatibility
    with future extensions to the enumeration".
  - {ueId} and other path-variable value formats. TS 29.571 VarUeId ends in a
    catch-all alternative.
  - A missing body on a `required: true` requestBody, and a body that fails to
    parse. data/schema.md: raw_body is usually null; that is the collector, not
    the request.
  - HTTP headers, status codes, response bodies, addresses, ports. data/
    schema.md says they are not in this stream.
"""
