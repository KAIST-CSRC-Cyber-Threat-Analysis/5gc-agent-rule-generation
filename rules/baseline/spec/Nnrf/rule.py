# Nnrf 인터페이스(모든 NF <-> NRF)의 규격/배치 기반 무상태 침입탐지 규칙
"""Nnrf invariant rule.

Every condition below is derived from a document in this workspace:
  spec/openapi/TS29510_Nnrf_NFManagement.yaml
  spec/openapi/TS29510_Nnrf_NFDiscovery.yaml
  spec/text/29500-j70.txt   (TS 29.500, SBI common rules)
  deployment.md, operations.md

No condition uses a window, an interval, a count, a rate, a ratio or a timeout,
and no condition remembers anything about a previous event.  ``ctx`` holds only
tables transcribed from the specification.  See EVIDENCE at the bottom.
"""

import json
import re
import uuid

IFACE = "Nnrf"


# --------------------------------------------------------------------------
# Tables transcribed from the specification (no traffic involved)
# --------------------------------------------------------------------------

# TS29510_Nnrf_NFManagement.yaml  components/schemas/NFType  (enum branch).
# NOTE: the schema is `anyOf: [<enum>, {type: string}]`, i.e. the enum is
# *extensible*.  This set is therefore only used to decide whether a token is a
# recognisable 3GPP NF type -- never to reject a value for not being in it.
NF_TYPES = frozenset([
    "NRF", "UDM", "AMF", "SMF", "AUSF", "NEF", "PCF", "SMSF", "NSSF", "UDR",
    "LMF", "GMLC", "5G_EIR", "SEPP", "UPF", "N3IWF", "AF", "UDSF", "BSF",
    "CHF", "NWDAF", "PCSCF", "CBCF", "HSS", "UCMF", "SOR_AF", "SPAF", "MME",
    "SCSAS", "SCEF", "SCP", "NSSAAF", "ICSCF", "SCSCF", "DRA", "IMS_AS",
    "AANF", "5G_DDNMF", "NSACF", "MFAF", "EASDF", "DCCF", "MB_SMF", "TSCTSF",
    "ADRF", "GBA_BSF", "CEF", "MB_UPF", "NSWOF", "PKMF", "MNPF", "SMS_GMSC",
    "SMS_IWMSC", "MBSF", "MBSTF", "PANF", "IP_SM_GW", "SMS_ROUTER", "DCSF",
    "MRF", "MRFP", "MF", "SLPKMF", "RH", "EIF", "AIOTF", "ADM", "SENF",
])

# deployment.md: "Network functions deployed | AMF, AUSF, BSF, NRF, NSSF, PCF,
# SCP, SMF, UDM, UDR".  Fixed when the core was built.
DEPLOYED_NF = frozenset(
    ["AMF", "AUSF", "BSF", "NRF", "NSSF", "PCF", "SCP", "SMF", "UDM", "UDR"]
)

# operations.md: the NRF exposes Nnrf_NFManagement (nnrf-nfm),
# Nnrf_NFDiscovery (nnrf-disc), Nnrf_AccessToken (nnrf-oauth2) and
# Nnrf_Bootstrapping.  No other SBI API is served by an NRF.
NRF_API_NAMES = frozenset(["nnrf-nfm", "nnrf-disc", "nnrf-oauth2"])

# The two APIs whose OpenAPI definition is present in spec/openapi/.  Only
# these are checked structurally; everything else is left alone.
MODELLED_APIS = frozenset(["nnrf-nfm", "nnrf-disc"])

# TS 29.501 clause 4.4 / TS 29.500: an SBI apiName is "n<nf>-<service>".
API_NAME_RE = re.compile(r"^n[a-z0-9][a-z0-9]+-[a-z0-9-]+$")

# Placeholders used in the resource templates below.
UUID_SEG = "{uuid}"
FREE_SEG = "{str}"

# paths: of TS29510_Nnrf_NFManagement.yaml and TS29510_Nnrf_NFDiscovery.yaml,
# with the method list each resource actually defines.
#   key   = (apiName, tuple of resource path segments after {apiRoot}/<api>/<ver>)
#   value = frozenset of methods defined for that resource
RESOURCES = {
    # --- TS29510_Nnrf_NFManagement.yaml -----------------------------------
    ("nnrf-nfm", ("nf-instances",)): frozenset(["GET", "OPTIONS"]),
    ("nnrf-nfm", ("nf-instances", UUID_SEG)):
        frozenset(["GET", "PUT", "PATCH", "DELETE"]),
    ("nnrf-nfm", ("shared-data",)): frozenset(["GET"]),
    ("nnrf-nfm", ("shared-data", UUID_SEG)):
        frozenset(["GET", "PUT", "PATCH", "DELETE"]),
    ("nnrf-nfm", ("subscriptions",)): frozenset(["POST"]),
    ("nnrf-nfm", ("subscriptions", FREE_SEG)): frozenset(["PATCH", "DELETE"]),
    # --- TS29510_Nnrf_NFDiscovery.yaml ------------------------------------
    ("nnrf-disc", ("nf-instances",)): frozenset(["GET"]),
    ("nnrf-disc", ("searches", FREE_SEG)): frozenset(["GET"]),
    ("nnrf-disc", ("searches", FREE_SEG, "complete")): frozenset(["GET"]),
    ("nnrf-disc", ("scp-domain-routing-info",)): frozenset(["GET"]),
    ("nnrf-disc", ("scp-domain-routing-info-subs",)): frozenset(["POST"]),
    ("nnrf-disc", ("scp-domain-routing-info-subs", FREE_SEG)):
        frozenset(["DELETE"]),
}

# `required: true` query parameters, per (apiName, resource template, method).
REQUIRED_QUERY = {
    # TS29510_Nnrf_NFDiscovery.yaml /nf-instances get: target-nf-type and
    # requester-nf-type both carry `required: true`.
    ("nnrf-disc", ("nf-instances",), "GET"): ("target-nf-type",
                                              "requester-nf-type"),
    # TS29510_Nnrf_NFManagement.yaml /shared-data get: shared-data-ids
    # carries `required: true`.
    ("nnrf-nfm", ("shared-data",), "GET"): ("shared-data-ids",),
}

# `required:` properties of the schema each requestBody references.
REQUIRED_BODY = {
    # NFProfile.required: [nfInstanceId, nfType, nfStatus]
    ("nnrf-nfm", ("nf-instances", UUID_SEG), "PUT"):
        ("nfInstanceId", "nfType", "nfStatus"),
    # SharedData.required: [sharedDataId]
    ("nnrf-nfm", ("shared-data", UUID_SEG), "PUT"): ("sharedDataId",),
    # SubscriptionData.required: [nfStatusNotificationUri]
    ("nnrf-nfm", ("subscriptions",), "POST"): ("nfStatusNotificationUri",),
    # ScpDomainRoutingInfoSubscription.required: [callbackUri]
    ("nnrf-disc", ("scp-domain-routing-info-subs",), "POST"): ("callbackUri",),
}

# Resources whose PATCH requestBody is declared solely as
# `application/json-patch+json: {type: array, items: PatchItem, minItems: 1}`.
JSON_PATCH_RESOURCES = frozenset([
    ("nnrf-nfm", ("nf-instances", UUID_SEG)),
    ("nnrf-nfm", ("shared-data", UUID_SEG)),
    ("nnrf-nfm", ("subscriptions", FREE_SEG)),
])

# IETF RFC 6902, referenced by TS29571_CommonData PatchItem.
PATCH_OPS = frozenset(["add", "remove", "replace", "move", "copy", "test"])

# NFService.required: [serviceInstanceId, serviceName, versions, scheme,
# nfServiceStatus]  (TS29510_Nnrf_NFManagement.yaml)
NFSERVICE_REQUIRED = ("serviceInstanceId", "serviceName", "versions",
                      "scheme", "nfServiceStatus")

# NFProfile anyOf: [required fqdn] / [required ipv4Addresses] /
# [required ipv6Addresses]
NFPROFILE_ADDR_ANYOF = ("fqdn", "ipv4Addresses", "ipv6Addresses")


def build(train_normal):
    """Ignore train_normal entirely.  Return the specification tables."""
    return {
        "nf_types": NF_TYPES,
        "deployed": DEPLOYED_NF,
        "nrf_apis": NRF_API_NAMES,
        "modelled_apis": MODELLED_APIS,
        "resources": RESOURCES,
        "required_query": REQUIRED_QUERY,
        "required_body": REQUIRED_BODY,
        "json_patch": JSON_PATCH_RESOURCES,
        "patch_ops": PATCH_OPS,
    }


# --------------------------------------------------------------------------
# helpers -- pure functions of the single event in front of us
# --------------------------------------------------------------------------

def _nf_token(value, nf_types):
    """Uppercase NF-type token, or None if the value is not recognisable.

    Deliberately conservative: anything that is not verbatim a 3GPP NFType
    enumeration value yields None, so unfamiliar naming conventions never
    trigger a condition.
    """
    if not isinstance(value, str):
        return None
    token = value.strip().upper()
    return token if token in nf_types else None


def _nf_token_loose(value, nf_types):
    """Same, but tolerant of an NF name that embeds the NF type.

    Used *only* by the direction gate (C5), never by a condition that fires,
    so a mis-attribution can only change which further checks are applied -
    never raise an alert on its own.  Requires an unambiguous single match.
    """
    strict = _nf_token(value, nf_types)
    if strict is not None:
        return strict
    if not isinstance(value, str):
        return None
    found = None
    for part in re.split(r"[^0-9A-Za-z_]+", value.upper()):
        if part in nf_types:
            if found is not None and found != part:
                return None          # ambiguous -> attribute nothing
            found = part
    return found


def _ua_nf_token(user_agent, nf_types):
    """NF type claimed at the head of a User-Agent, per TS 29.500 Table
    5.2.2.2-1: 'The pattern of the content should start with the value of NF
    type (e.g. "UDM") ... followed by a "-"'.  None when it does not."""
    if not isinstance(user_agent, str):
        return None
    head = re.split(r"[-/\s;,]", user_agent.strip())
    if not head:
        return None
    token = head[0].upper()
    return token if token in nf_types else None


def _is_uuid(segment):
    try:
        uuid.UUID(str(segment))
        return True
    except (ValueError, AttributeError, TypeError):
        return False


def _split_path(path):
    """-> (segments, query string).  Percent-decoding is not attempted."""
    raw = str(path)
    body, _, query = raw.partition("?")
    body, _, _frag = body.partition("#")
    return [s for s in body.split("/") if s != ""], query


def _query_keys(query):
    keys = set()
    for item in query.split("&"):
        if not item:
            continue
        name, _, _value = item.partition("=")
        keys.add(name)
    return keys


def _query_first(query, wanted):
    for item in query.split("&"):
        if not item:
            continue
        name, _, value = item.partition("=")
        if name == wanted:
            return value
    return None


def _locate_api(segments, api_name_re):
    """Find the SBI apiName segment and return (apiName, resource segments).

    TS 29.501 clause 4.4.1: a resource URI is
    {apiRoot}/<apiName>/<apiVersion>/<apiSpecificResourceUriPart>, and apiRoot
    may itself carry a deployment-specific path prefix -- hence the scan.
    Returns (None, None) when no apiName-shaped segment is present.
    """
    tail = list(segments)
    while tail:
        head = tail.pop(0)
        if api_name_re.match(head):
            if not tail:
                return head, None          # no apiVersion -> nothing to match
            tail.pop(0)                    # apiVersion
            return head, tuple(tail)
    return None, None


def _match_template(api, resource, resources):
    """Return the matching template key, or None.

    A variable segment matches either placeholder; the UUID placeholder is
    additionally format-checked by the caller.
    """
    for (tpl_api, tpl) in resources:
        if tpl_api != api or len(tpl) != len(resource):
            continue
        ok = True
        for tpl_seg, seg in zip(tpl, resource):
            if tpl_seg in (UUID_SEG, FREE_SEG):
                if seg == "":
                    ok = False
                    break
            elif tpl_seg != seg:
                ok = False
                break
        if ok:
            return (tpl_api, tpl)
    return None


def _json_body(raw_body):
    if not isinstance(raw_body, str) or raw_body.strip() == "":
        return None
    try:
        return json.loads(raw_body)
    except ValueError:
        return None


# --------------------------------------------------------------------------
# detect
# --------------------------------------------------------------------------

def detect(event, ctx):
    """True when this single request is something Nnrf cannot legitimately
    carry.  Whenever a condition's input is missing, the condition abstains."""
    if not isinstance(event, dict):
        return False

    nf_types = ctx["nf_types"]
    deployed = ctx["deployed"]

    iface = event.get("iface")
    if iface is not None and iface != IFACE:
        return False

    src = _nf_token(event.get("src_nf"), nf_types)
    dst = _nf_token(event.get("dst_nf"), nf_types)

    # -- C1 -- endpoint is a 3GPP NF type the operator did not deploy.
    # deployment.md: "both ends must be network functions it actually deployed".
    if src is not None and src not in deployed:
        return True
    if dst is not None and dst not in deployed:
        return True

    # -- C2 -- neither end of the hop is the NRF or the SCP.
    # deployment.md "This interface carries every network function <-> NRF";
    # operations.md "NF쌍: 모든 NF <-> NRF".  In Indirect Communication the
    # far end of the operation is still the NRF, but the *hop on the wire* is
    # NF<->SCP: TS 23.501 clause 7.1.1, "In Indirect Communication, the NF
    # Service consumer communicates with the target NF Service producer via a
    # SCP."  The SCP is deployed here (deployment.md), so a hop that has the
    # SCP at one end is a legitimate leg of an NF<->NRF operation.
    if (src is not None and dst is not None
            and not ({"NRF", "SCP"} & {src, dst})):
        return True

    # -- C3 -- User-Agent claims an NF type the operator did not deploy.
    # TS 29.500 Table 5.2.2.2-1 + NOTE 1 (the token is an NFType value) and
    # deployment.md (the deployed set).  Only fires on a recognised NF type.
    ua = _ua_nf_token(event.get("user_agent"), nf_types)
    if ua is not None and ua not in deployed:
        return True

    path = event.get("path")
    method = event.get("method")
    if not isinstance(path, str) or path.strip() == "":
        return False
    segments, query = _split_path(path)
    if not segments:
        return False

    api, resource = _locate_api(segments, API_NAME_RE)
    if api is None:
        # Not an SBI apiName-shaped URI (bootstrapping, /oauth2/token, a
        # notification callback URI, ...).  Nothing asserted.
        return False

    # -- C4 -- an SBI API the NRF does not expose, addressed to the NRF.
    # operations.md lists the NRF's services: NFManagement, NFDiscovery,
    # AccessToken, Bootstrapping.  Nothing else is served by an NRF.
    if dst == "NRF" and api not in ctx["nrf_apis"]:
        return True

    if api not in ctx["modelled_apis"]:
        # nnrf-oauth2 has no OpenAPI file here -> nothing further asserted.
        return False

    # -- C5 -- direction gate.  Everything from here on is a statement about
    # resources *hosted by the NRF* (TS29510 `servers: {apiRoot}/nnrf-nfm/v1`
    # and `{apiRoot}/nnrf-disc/v1`), so it is asserted only for requests whose
    # receiver is the NRF.  A request sent *by* the NRF to an NF is a
    # notification to a subscriber-chosen callback URI (operations.md,
    # CreateSubscription: "변경 시 구독에 등록된 콜백 URI로 통지"); that URI is
    # free-form and may reuse any path shape, so nothing is asserted about it.
    src_g = _nf_token_loose(event.get("src_nf"), nf_types)
    dst_g = _nf_token_loose(event.get("dst_nf"), nf_types)
    if src_g == "NRF" and dst_g != "NRF":
        return False
    # The same abstention for the relayed leg of that notification: TS 23.501
    # clause 7.1.1 - "Whether a NF Service Consumer (e.g. in the case of
    # requests or subscriptions) or NF Service Producer (e.g. in the case of
    # notifications) uses Direct Communication or Indirect Communication by
    # using an SCP is based on the local configuration" - so SCP -> NF carries
    # the NRF's notification to the subscriber's callback URI.
    if src_g == "SCP" and dst_g is not None and dst_g != "NRF":
        return False
    # An SCP receiving a request from an NF is routing it onward to the
    # producer (TS 23.501 clause 7.1.2: "The SCP routes messages between NF
    # service consumers and NF service producers"); for an nnrf-nfm/nnrf-disc
    # URI that producer is the NRF, so the OpenAPI applies to this leg too.
    to_nrf = ((dst_g == "NRF")
              or (dst_g == "SCP" and src_g is not None
                  and src_g not in ("NRF", "SCP"))
              or (dst_g is None and src_g is not None and src_g != "NRF"))
    if not to_nrf:
        return False

    if not resource:
        return False

    upper_method = method.strip().upper() if isinstance(method, str) else None

    template = _match_template(api, resource, ctx["resources"])

    # -- C6 -- path not defined in this service's OpenAPI `paths:`.
    # TS 29.500 Table (RESOURCE_URI_STRUCTURE_NOT_FOUND, 404): a path segment
    # of the apiSpecificResourceUriPart matches neither a known variable part
    # nor a known fixed part.
    if template is None:
        return True

    _tpl_api, tpl = template

    # -- C7 -- variable path segment violates its declared format.
    # NfInstanceId (TS29571 CommonData, `format: uuid`) for
    # /nf-instances/{nfInstanceID}; `type: string, format: uuid` for
    # /shared-data/{sharedDataId}.
    for tpl_seg, seg in zip(tpl, resource):
        if tpl_seg == UUID_SEG and not _is_uuid(seg):
            return True

    # -- C8 -- method the resource does not define.
    # TS 29.500 clause 6: "If the NF supports the HTTP method for several
    # resources in the API, but not for the target resource of a given HTTP
    # request, the NF shall reject the request with ... 405 Method Not
    # Allowed".  OPTIONS is exempt: TS 29.500 clause 6.9.2 allows it on any
    # target resource.  HEAD is accepted wherever GET is defined.
    allowed = ctx["resources"][template]
    if upper_method is not None and upper_method not in allowed:
        if upper_method == "OPTIONS":
            pass
        elif upper_method == "HEAD" and "GET" in allowed:
            pass
        else:
            return True

    if upper_method is None:
        return False

    # -- C9 -- a `required: true` query parameter is absent.
    # TS 29.500: MANDATORY_IE_MISSING (400 Bad Request).
    required = ctx["required_query"].get((api, tpl, upper_method))
    if required is not None:
        present = _query_keys(query)
        for name in required:
            if name not in present:
                return True

    # -- C10 -- requester-nf-type names an NF type the operator did not deploy.
    # The requester is by definition one end of this hop (deployment.md).
    if (api, tpl, upper_method) == ("nnrf-disc", ("nf-instances",), "GET"):
        requester = _query_first(query, "requester-nf-type")
        if requester is not None:
            token = _nf_token(requester.replace("%20", " "), nf_types)
            if token is not None and token not in deployed:
                return True

    body = _json_body(event.get("raw_body"))
    if body is None:
        return False

    # -- C11 -- a `required:` body property is absent.
    required_props = ctx["required_body"].get((api, tpl, upper_method))
    if required_props is not None:
        if not isinstance(body, dict):
            return True
        for name in required_props:
            if name not in body:
                return True

    # -- C12 -- PUT /nf-instances/{nfInstanceID}: NFProfile constraints.
    if (api, tpl, upper_method) == ("nnrf-nfm", ("nf-instances", UUID_SEG),
                                    "PUT") and isinstance(body, dict):
        # NFProfile anyOf: one of fqdn / ipv4Addresses / ipv6Addresses.
        if not any(k in body for k in NFPROFILE_ADDR_ANYOF):
            return True
        # The registered profile is the profile of the NF at this end of the
        # hop; deployment.md fixes which NF types exist.
        nf_type = _nf_token(body.get("nfType"), nf_types)
        if nf_type is not None and nf_type not in deployed:
            return True
        # The body identifies the very resource named in the URI: parameter
        # nfInstanceID is the "Unique ID of the NF Instance to register" and
        # NFProfile.nfInstanceId is that same NfInstanceId.
        body_id = body.get("nfInstanceId")
        path_id = resource[-1]
        if isinstance(body_id, str) and _is_uuid(body_id) and _is_uuid(path_id):
            if uuid.UUID(body_id) != uuid.UUID(path_id):
                return True
        # NFService.required
        services = body.get("nfServices")
        if isinstance(services, list):
            for svc in services:
                if not isinstance(svc, dict):
                    return True
                for name in NFSERVICE_REQUIRED:
                    if name not in svc:
                        return True

    # -- C13 -- PUT /shared-data/{sharedDataId}: SharedData.sharedDataId is the
    # resource named in the URI.
    if (api, tpl, upper_method) == ("nnrf-nfm", ("shared-data", UUID_SEG),
                                    "PUT") and isinstance(body, dict):
        body_id = body.get("sharedDataId")
        path_id = resource[-1]
        if isinstance(body_id, str) and _is_uuid(body_id) and _is_uuid(path_id):
            if uuid.UUID(body_id) != uuid.UUID(path_id):
                return True

    # -- C14 -- PATCH body is not a JSON Patch document.
    # The three PATCH operations declare exactly one requestBody media type,
    # `application/json-patch+json`, schema `type: array, items: PatchItem,
    # minItems: 1`; PatchItem follows IETF RFC 6902 ("op", "path").
    if upper_method == "PATCH" and (api, tpl) in ctx["json_patch"]:
        if not isinstance(body, list):
            return True
        if not body:
            return True
        for item in body:
            if not isinstance(item, dict):
                return True
            if "op" not in item or "path" not in item:
                return True
            op = item.get("op")
            if isinstance(op, str) and op not in ctx["patch_ops"]:
                return True

    return False


EVIDENCE = """
Nnrf invariant rule - every condition, and the document line it comes from.

Scope gate
  Events whose `iface` is present and is not "Nnrf" are ignored.  Every
  condition abstains (returns False) when the field it needs is absent or
  unparseable; nothing is inferred from missing evidence.

No numbers, no memory
  The rule contains no window, interval, count, rate, ratio or threshold, and
  no numeric literal is compared against any observed quantity.  `build()`
  ignores its `train_normal` argument completely and returns only tables
  transcribed from the documents below.  `detect()` reads nothing but the one
  event handed to it plus those static tables; it writes nothing back to ctx.
  The `{uuid}` format check is done with `uuid.UUID()`, so even the UUID shape
  is expressed without digits.

--------------------------------------------------------------------------
C1  Endpoint is a 3GPP NF type the operator did not deploy
    deployment.md, "Network functions deployed": AMF, AUSF, BSF, NRF, NSSF,
    PCF, SCP, SMF, UDM, UDR.  deployment.md, "Communication model": "The only
    thing the deployment fixes here is that both ends must be network
    functions it actually deployed."
    Fires when src_nf or dst_nf is *verbatim* an NFType enumeration value
    (TS29510_Nnrf_NFManagement.yaml #/components/schemas/NFType) that is not
    in the deployed set - e.g. NEF, CHF, AF, NWDAF, SEPP, UPF.
    Deliberately abstains on any value that is not a recognised NFType token,
    so a site-specific naming convention can never trip it.

C2  Neither end of the hop is the NRF or the SCP
    deployment.md, "This interface carries | every network function <-> NRF".
    operations.md, "NF 쌍: 모든 NF <-> NRF".
    CORRECTED - the earlier form of this condition required the NRF to be one
    end of every hop, and fired on ordinary traffic.  It confused the
    *operation* (NF <-> NRF) with the *hop on the wire*.  deployment.md
    deploys an SCP and its "Communication model" says NF discovery and
    notification "may travel directly, without the SCP" - i.e. they may also
    travel through it.  TS 23.501 (spec/text/23501-k20.txt) clause 7.1.1: "In
    Indirect Communication, the NF Service consumer communicates with the
    target NF Service producer via a SCP", and clause 7.1.2: "In the case of
    Indirect Communication, an SCP is employed by the NF service consumer.
    The SCP routes messages between NF service consumers and NF service
    producers".  An NF <-> NRF operation carried indirectly is therefore two
    hops, NF <-> SCP and SCP <-> NRF, and neither leg has the NRF and the
    consumer at the same time.
    Now fires only when both endpoints are recognised NFType tokens and
    neither of them is the NRF or the SCP - e.g. an AMF <-> UDM hop claiming
    to be on Nnrf, which no combination of direct and indirect communication
    can produce.

C3  User-Agent claims an NF type the operator did not deploy
    TS 29.500 (spec/text/29500-j70.txt) Table 5.2.2.2-1, User-Agent row:
    "This header shall be mainly used to identify the NF type of the HTTP/2
    client ... The pattern of the content should start with the value of NF
    type (e.g. "UDM", see NOTE 1) or "SCP" ... followed by a "-"", and NOTE 1:
    "The value of NF type in the User-Agent header shall comply with the
    enumeration value (case insensitive) of Table 6.1.6.3.3-1 in TS 29.510".
    Combined with deployment.md's deployed-NF list.
    Same clause also covers the SCP case: for a request forwarded by an SCP
    the header still identifies the *original* NF, which in this deployment is
    still one of the deployed NFs - so SCP-mediated traffic cannot trip this.
    Fires only when the leading token is verbatim an NFType value; free-form
    User-Agent strings ("Open5GS/2.7.0") abstain.

C4  An SBI API the NRF does not expose, addressed to the NRF
    operations.md lists the NRF's services in full: Nnrf_NFManagement
    (nnrf-nfm), Nnrf_NFDiscovery (nnrf-disc), Nnrf_AccessToken (nnrf-oauth2)
    and Nnrf_Bootstrapping.  TS 29.501 clause 4.4 (cited by
    spec/openapi/*.yaml `servers: {apiRoot}/nnrf-nfm/v1`) gives the URI shape
    {apiRoot}/<apiName>/<apiVersion>/<apiSpecificResourceUriPart>.
    Fires when dst_nf is NRF and the apiName segment is apiName-shaped
    ("n<nf>-<service>") but is none of the NRF's own APIs - e.g. a
    /nudm-sdm/v2/... or /nudr-dr/v1/... request pointed at the NRF.
    Requests with no apiName-shaped segment at all (Nnrf_Bootstrapping
    "/bootstrapping", Nnrf_AccessToken "/oauth2/token", NRF->NF notification
    callback URIs, which are free-form) abstain.

C5  Direction gate (not itself a detection - it bounds C6..C14)
    spec/openapi/TS29510_Nnrf_NFManagement.yaml and
    TS29510_Nnrf_NFDiscovery.yaml, `servers: - url: {apiRoot}/nnrf-nfm/v1`
    and `{apiRoot}/nnrf-disc/v1`: these resources live on the NRF, which is
    the NF Service Producer; operations.md gives every listed operation the
    consumer role "NF" and the producer role "NRF".  Everything the OpenAPI
    says about paths, methods, parameters and bodies is therefore a statement
    about requests *received by* the NRF, and C6..C14 are applied only to
    those.
    In particular a request sent *by* the NRF to an NF is not judged at all:
    operations.md, CreateSubscription row - "변경 시 구독에 등록된 콜백 URI로
    통지" - the NRF posts notifications to a callback URI the subscriber chose
    (SubscriptionData.nfStatusNotificationUri, a bare `type: string`), which is
    free-form and in practice often reuses an "nnrf-nfm"-shaped path.
    Asserting the OpenAPI resource tree against such a URI would be wrong, so
    the rule abstains whenever src_nf is the NRF and dst_nf is not.
    CORRECTED alongside C2, for the same reason: the gate decided direction
    from src_nf/dst_nf alone and so could not place a hop that has the SCP at
    one end.  With Indirect Communication the SCP is a relay, not an endpoint
    (TS 23.501 clause 7.1.2, "The SCP routes messages between NF service
    consumers and NF service producers"), so it is now read through:
      - NF -> SCP carrying an nnrf-nfm / nnrf-disc URI is a request being
        routed onward to its producer, which for those apiNames is the NRF.
        C6..C14 are asserted on it, exactly as on SCP -> NRF.
      - SCP -> NF is the relayed leg of a producer's notification and is
        abstained on, exactly as NRF -> NF already was.  TS 23.501 clause
        7.1.1: "Whether a NF Service Consumer (e.g. in the case of requests or
        subscriptions) or NF Service Producer (e.g. in the case of
        notifications) uses Direct Communication or Indirect Communication by
        using an SCP is based on the local configuration".
        This is what covers the deployment's notification callback URI
        (Open5GS posts to "/nnrf-nfm/v1/nf-status-notify", which is an
        nnrf-nfm-shaped path that is deliberately absent from the OpenAPI
        `paths:` - TS29510_Nnrf_NFManagement.yaml declares the notification
        endpoint as a `callbacks:` entry keyed
        `{$request.body#/nfStatusNotificationUri}`, i.e. a URI the subscriber
        chooses).  It is handled by direction, not by naming that path, so a
        deployment that picks a different callback URI is covered too.
    A hop whose src_nf is unknown is still abstained on: direction cannot be
    established, and C5 never fires on its own.
    The gate resolves src_nf/dst_nf with a tolerant match (an NF name that
    embeds an NFType token, e.g. "open5gs-nrf", still resolves to NRF), since
    a gate decision never raises an alert by itself; C1, C2, C3, C4, C10 and
    C12, which do fire, all use the strict verbatim match instead.

C6  Path not defined in this service's OpenAPI `paths:`
    The complete `paths:` of the two OpenAPI files:
      TS29510_Nnrf_NFManagement.yaml -
        /nf-instances, /nf-instances/{nfInstanceID}, /shared-data,
        /shared-data/{sharedDataId}, /subscriptions,
        /subscriptions/{subscriptionID}
      TS29510_Nnrf_NFDiscovery.yaml -
        /nf-instances, /searches/{searchId}, /searches/{searchId}/complete,
        /scp-domain-routing-info, /scp-domain-routing-info-subs,
        /scp-domain-routing-info-subs/{subscriptionID}
    TS 29.500 Table 5.2.7.2-1, RESOURCE_URI_STRUCTURE_NOT_FOUND (404 Not
    Found): "The request is rejected because a path segment of an
    'apiSpecificResourceUriPart' ... neither matches the format of an expected
    known variable part nor matches the name of an expected fixed part".
    Fires on any resource part under nnrf-nfm or nnrf-disc that matches no
    template - wrong segment count, unknown collection name, extra trailing
    segment, an injected "../" segment, and so on.

C7  Variable path segment violates its declared format
    TS29510_Nnrf_NFManagement.yaml /nf-instances/{nfInstanceID}: parameter
    nfInstanceID -> TS29571_CommonData NfInstanceId (`format: uuid`).
    TS29510_Nnrf_NFManagement.yaml /shared-data/{sharedDataId}: parameter
    sharedDataId, `type: string, format: uuid`.
    Fires when that segment is not a UUID.
    {searchId} and {subscriptionID} are NOT format-checked: searchId is a
    bare `type: string`, and although /subscriptions/{subscriptionID} carries
    a `pattern:` in the YAML, that pattern forbids '-' in the base identifier
    while real NRFs mint UUID subscription IDs, so asserting it would be wrong.

C8  Method the resource does not define
    The method list above each `operationId:` in the two OpenAPI files:
      nnrf-nfm /nf-instances            GET, OPTIONS
      nnrf-nfm /nf-instances/{id}       GET, PUT, PATCH, DELETE
      nnrf-nfm /shared-data             GET
      nnrf-nfm /shared-data/{id}        GET, PUT, PATCH, DELETE
      nnrf-nfm /subscriptions           POST
      nnrf-nfm /subscriptions/{id}      PATCH, DELETE
      nnrf-disc /nf-instances           GET
      nnrf-disc /searches/{id}          GET
      nnrf-disc /searches/{id}/complete GET
      nnrf-disc /scp-domain-routing-info        GET
      nnrf-disc /scp-domain-routing-info-subs   POST
      nnrf-disc /scp-domain-routing-info-subs/{id}  DELETE
    TS 29.500 clause 6.1: "If the NF supports the HTTP method for several
    resources in the API, but not for the target resource of a given HTTP
    request, the NF shall reject the request with the HTTP status code
    '405 Method Not Allowed'".
    Two documented exemptions are honoured, so they are never flagged:
      - OPTIONS on any resource - TS 29.500 clause 6.9.2: "The OPTIONS
        method ... may be used by a NF Service Consumer to determine the
        communication options supported by a NF Service Producer for a target
        resource."
      - HEAD wherever GET is defined (IETF RFC 9110 9.3.2).

C9  A `required: true` query parameter is absent
    TS29510_Nnrf_NFDiscovery.yaml /nf-instances get:
      - name: target-nf-type     ... required: true
      - name: requester-nf-type  ... required: true
    TS29510_Nnrf_NFManagement.yaml /shared-data get:
      - name: shared-data-ids    ... required: true
    TS 29.500 Table 5.2.7.2-1, MANDATORY_IE_MISSING (400 Bad Request).

C10 requester-nf-type names an NF type the operator did not deploy
    TS29510_Nnrf_NFDiscovery.yaml /nf-instances get, parameter
    requester-nf-type, "Type of the requester NF".  The requester is by
    definition the NF at this end of the hop, and deployment.md fixes which
    NFs exist.
    target-nf-type is deliberately NOT checked: a consumer may legitimately
    search for a type that happens not to be deployed and receive an empty
    result.

C11 A `required:` body property is absent
    TS29510_Nnrf_NFManagement.yaml:
      NFProfile.required:          nfInstanceId, nfType, nfStatus
        (requestBody of PUT /nf-instances/{nfInstanceID}, `required: true`)
      SharedData.required:         sharedDataId
        (requestBody of PUT /shared-data/{sharedDataId}, `required: true`)
      SubscriptionData.required:   nfStatusNotificationUri
        (requestBody of POST /subscriptions, `required: true`)
    TS29510_Nnrf_NFDiscovery.yaml:
      ScpDomainRoutingInfoSubscription.required: callbackUri
        (requestBody of POST /scp-domain-routing-info-subs, `required: true`)
    Also fires when such a requestBody is present but is not a JSON object.
    Only evaluated when raw_body is present and parses as JSON; an absent
    body abstains.

C12 PUT /nf-instances/{nfInstanceID} - further NFProfile constraints
    TS29510_Nnrf_NFManagement.yaml #/components/schemas/NFProfile:
      anyOf:
        - required: [ fqdn ]
        - required: [ ipv4Addresses ]
        - required: [ ipv6Addresses ]
    -> a profile carrying none of the three is invalid.
    NFProfile.nfType is the type of the NF being registered, i.e. one end of
    this hop; deployment.md fixes the deployed set -> registering a profile
    for an undeployed NF type (NEF, CHF, AF, ...) cannot be legitimate here.
    Parameter nfInstanceID is the "Unique ID of the NF Instance to register"
    and NFProfile.nfInstanceId is that same NfInstanceId, so a body that
    claims a different UUID than the URI is not a registration of the
    addressed resource.  Compared only when both are well-formed UUIDs.
    NFService.required: serviceInstanceId, serviceName, versions, scheme,
    nfServiceStatus - applied to each entry of NFProfile.nfServices.
    NFProfile.nfStatus values are NOT enum-checked: NFStatus is declared
    `anyOf: [<enum>, {type: string}]`, i.e. the enumeration is extensible.
    The same reasoning keeps ServiceName and NFType values themselves out of
    the rule - only the deployment constraint is asserted on them.

C13 PUT /shared-data/{sharedDataId} - body must identify the addressed
    resource.  TS29510_Nnrf_NFManagement.yaml parameter sharedDataId,
    "Unique ID of the Shared Data to register", and SharedData.sharedDataId.
    Compared only when both are well-formed UUIDs.

C14 PATCH body is not a JSON Patch document
    TS29510_Nnrf_NFManagement.yaml - the requestBody of
    PATCH /nf-instances/{nfInstanceID}, PATCH /shared-data/{sharedDataId} and
    PATCH /subscriptions/{subscriptionID} each declares exactly one media
    type, `application/json-patch+json`, with
    `schema: {type: array, items: PatchItem, minItems: 1}`.
    PatchItem follows IETF RFC 6902, whose members are "op" and "path", with
    "op" one of add / remove / replace / move / copy / test.
    Fires when the parsed body is not an array, is an empty array, contains a
    non-object element, an element without "op" or "path", or a string "op"
    outside the RFC 6902 set.
    (An unrecognised non-string "op" abstains rather than guessing.)

--------------------------------------------------------------------------
Deliberately NOT asserted
  - Anything requiring a response code, a response body, an HTTP header
    (including 3gpp-Sbi-*), an address, a port or a session id: data/schema.md
    states these are not in the stream.
  - Enum membership of NFType / NFStatus / ServiceName / NotificationType /
    NotificationEventType values: every one of these schemas in
    TS29510_Nnrf_NFManagement.yaml is `anyOf: [<enum>, {type: string}]`, i.e.
    explicitly extensible, so an unlisted value is not a violation.
  - apiVersion: the `servers:` entry fixes "v1", but a version segment is a
    deployment/migration matter, so the segment is skipped without checking.
  - /scp-domain-routing-info* consumer identity: TS 29.510 models these as
    SCP-oriented, but neither the OpenAPI nor operations.md restricts the
    consumer in words, so no consumer condition is written for them.
  - Optional parameters, optional body fields, vendor extensions, and any
    operation the standard leaves optional.
"""
