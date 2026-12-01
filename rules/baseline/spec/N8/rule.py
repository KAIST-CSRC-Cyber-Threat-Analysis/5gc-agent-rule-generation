# N8(AMF<->UDM) 인터페이스에서 규격상 존재할 수 없는 단일 요청을 판정하는 무상태 탐지 규칙
"""
N8 (AMF <-> UDM) stateless, numberless intrusion detection rule.

Every table below is transcribed from the specification documents in the task
workspace (spec/openapi/TS29503_Nudm_SDM.yaml, spec/openapi/TS29503_Nudm_UECM.yaml,
spec/text/23501-k20.txt, spec/text/23502-k20.txt) and from deployment.md.
`build(train_normal)` ignores its argument completely; nothing is measured, counted,
remembered or accumulated.  `detect()` decides from one event and the tables alone.
"""

import json

IFACE = "N8"


# ---------------------------------------------------------------------------
# deployment.md, "Communication model":
#   "Every request on this interface is relayed by the SCP, so exactly one end of
#    a hop is the SCP.  The legitimate hops are therefore AMF -> SCP, SCP -> AMF,
#    UDM -> SCP, SCP -> UDM (plus SCP -> SCP ...)."
# ---------------------------------------------------------------------------
LEGITIMATE_HOPS = frozenset([
    ("AMF", "SCP"),
    ("SCP", "AMF"),
    ("UDM", "SCP"),
    ("SCP", "UDM"),
    ("SCP", "SCP"),
])

# A hop on which the AMF (service consumer) is reaching the UDM (service producer).
HOPS_TOWARD_UDM = frozenset([("AMF", "SCP"), ("SCP", "UDM")])
# A hop on which the UDM is reaching the AMF (notification / callback direction).
HOPS_TOWARD_AMF = frozenset([("UDM", "SCP"), ("SCP", "AMF")])


# ---------------------------------------------------------------------------
# servers: in each OpenAPI file fixes the API name and version of the two
# services this interface carries:
#   TS29503_Nudm_SDM.yaml   servers[0].url = '{apiRoot}/nudm-sdm/v2'
#   TS29503_Nudm_UECM.yaml  servers[0].url = '{apiRoot}/nudm-uecm/v1'
# ---------------------------------------------------------------------------
SERVICE_VERSION = {
    "nudm-sdm": "v2",
    "nudm-uecm": "v1",
}


# ---------------------------------------------------------------------------
# paths: of TS29503_Nudm_SDM.yaml -- resource template -> methods the resource
# defines.  Anything not listed here is not a resource/method of this API.
# ---------------------------------------------------------------------------
SDM_PATHS = {
    "/{supi}": {"GET"},
    "/{supi}/nssai": {"GET"},
    "/{supi}/ue-context-in-amf-data": {"GET"},
    "/{supi}/am-data": {"GET"},
    "/{supi}/am-data/ecr-data": {"GET"},
    "/{supi}/smf-select-data": {"GET"},
    "/{supi}/ue-context-in-smf-data": {"GET"},
    "/{supi}/ue-context-in-smsf-data": {"GET"},
    "/{supi}/trace-data": {"GET"},
    "/{supi}/sm-data": {"GET"},
    "/{supi}/sms-data": {"GET"},
    "/{supi}/sms-mng-data": {"GET"},
    "/{ueId}/lcs-privacy-data": {"GET"},
    "/{supi}/lcs-mo-data": {"GET"},
    "/{supi}/lcs-bca-data": {"GET"},
    "/{supi}/lcs-subscription-data": {"GET"},
    "/{supi}/v2x-data": {"GET"},
    "/{supi}/prose-data": {"GET"},
    "/{supi}/5mbs-data": {"GET"},
    "/{supi}/uc-data": {"GET"},
    "/{ueId}/sdm-subscriptions": {"POST"},
    "/{ueId}/sdm-subscriptions/{subscriptionId}": {"DELETE", "PATCH"},
    "/{ueId}/id-translation-result": {"GET"},
    "/{supi}/am-data/sor-ack": {"PUT"},
    "/{supi}/am-data/upu-ack": {"PUT"},
    "/{supi}/am-data/subscribed-snssais-ack": {"PUT"},
    "/{supi}/am-data/cag-ack": {"PUT"},
    "/{supi}/am-data/update-sor": {"POST"},
    "/shared-data": {"GET"},
    "/shared-data-subscriptions": {"POST"},
    "/shared-data-subscriptions/{subscriptionId}": {"DELETE", "PATCH"},
    "/group-data/group-identifiers": {"GET"},
    "/shared-data/{sharedDataId}": {"GET"},
    "/multiple-identifiers": {"GET"},
    "/{supi}/time-sync-data": {"GET"},
    "/{supi}/ranging-slpos-data": {"GET"},
    "/{supi}/a2x-data": {"GET"},
    "/{ueId}/rangingsl-privacy-data": {"GET"},
}

# ---------------------------------------------------------------------------
# paths: of TS29503_Nudm_UECM.yaml
# ---------------------------------------------------------------------------
UECM_PATHS = {
    "/{ueId}/registrations": {"GET"},
    "/{ueId}/registrations/send-routing-info-sm": {"POST"},
    "/{ueId}/registrations/amf-3gpp-access": {"PUT", "PATCH", "GET"},
    "/{ueId}/registrations/amf-3gpp-access/dereg-amf": {"POST"},
    "/{ueId}/registrations/amf-3gpp-access/pei-update": {"POST"},
    "/{ueId}/registrations/amf-3gpp-access/roaming-info-update": {"POST"},
    "/{ueId}/registrations/amf-non-3gpp-access": {"PUT", "PATCH", "GET"},
    "/{ueId}/registrations/smf-registrations": {"GET"},
    "/{ueId}/registrations/smf-registrations/{pduSessionId}":
        {"PUT", "DELETE", "GET", "PATCH"},
    "/{ueId}/registrations/smsf-3gpp-access": {"PUT", "DELETE", "GET", "PATCH"},
    "/{ueId}/registrations/smsf-non-3gpp-access": {"PUT", "DELETE", "GET", "PATCH"},
    "/{ueId}/registrations/ip-sm-gw": {"PUT", "DELETE", "GET"},
    "/restore-pcscf": {"POST"},
    "/{ueId}/registrations/location": {"GET"},
    "/{ueId}/registrations/nwdaf-registrations": {"GET"},
    "/{ueId}/registrations/nwdaf-registrations/{nwdafRegistrationId}":
        {"PUT", "DELETE", "PATCH"},
    "/{ueId}/registrations/trigger-auth": {"GET"},
}

API_PATHS = {"nudm-sdm": SDM_PATHS, "nudm-uecm": UECM_PATHS}


# ---------------------------------------------------------------------------
# parameters: with `required: true` and `in: query`.
# (service, template, method) -> query parameter names that must be present.
# ---------------------------------------------------------------------------
REQUIRED_QUERY = {
    ("nudm-sdm", "/{supi}", "GET"): ("dataset-names",),
    ("nudm-sdm", "/shared-data", "GET"): ("shared-data-ids",),
    ("nudm-uecm", "/{ueId}/registrations", "GET"): ("registration-dataset-names",),
}


# ---------------------------------------------------------------------------
# `required:` of the request body schemas of the operations the AMF invokes.
# Only applied when a body is actually observed and parses to a JSON object.
# ---------------------------------------------------------------------------
REQUIRED_BODY = {
    # components.schemas.SdmSubscription.required (TS29503_Nudm_SDM.yaml)
    ("nudm-sdm", "/{ueId}/sdm-subscriptions", "POST"):
        ("nfInstanceId", "callbackReference", "monitoredResourceUris"),
    # components.schemas.Amf3GppAccessRegistration.required (TS29503_Nudm_UECM.yaml)
    ("nudm-uecm", "/{ueId}/registrations/amf-3gpp-access", "PUT"):
        ("amfInstanceId", "deregCallbackUri", "guami", "ratType"),
    # components.schemas.Amf3GppAccessRegistrationModification.required
    ("nudm-uecm", "/{ueId}/registrations/amf-3gpp-access", "PATCH"):
        ("guami",),
    # components.schemas.AmfNon3GppAccessRegistration.required
    ("nudm-uecm", "/{ueId}/registrations/amf-non-3gpp-access", "PUT"):
        ("amfInstanceId", "imsVoPs", "deregCallbackUri", "guami", "ratType"),
    # components.schemas.AmfNon3GppAccessRegistrationModification.required
    ("nudm-uecm", "/{ueId}/registrations/amf-non-3gpp-access", "PATCH"):
        ("guami",),
}


# ---------------------------------------------------------------------------
# Resource trees of the UDM whose service consumer is, per the specification,
# some network function other than the AMF.  They are therefore not this
# interface's to read or write.  (service, template) entries forbid the whole
# resource; (service, template, method) entries forbid one method only.
# ---------------------------------------------------------------------------
FORBIDDEN_RESOURCES = frozenset([
    # Session Management Subscription Data: retrieved by the SMF (N10).
    ("nudm-sdm", "/{supi}/sm-data"),
    # SMS Management Subscription data: retrieved by the SMSF over N21.
    ("nudm-sdm", "/{supi}/sms-mng-data"),
    # Identifier translation (GPSI<->SUPI): invoked by the NEF.
    ("nudm-sdm", "/{ueId}/id-translation-result"),
    # External/Internal group identifier translation: invoked by the NEF.
    ("nudm-sdm", "/group-data/group-identifiers"),
    # SMSF's own registration resource, written/read by the SMSF over N21.
    ("nudm-uecm", "/{ueId}/registrations/smsf-3gpp-access"),
    ("nudm-uecm", "/{ueId}/registrations/smsf-non-3gpp-access"),
    # IP-SM-GW's own registration resource.
    ("nudm-uecm", "/{ueId}/registrations/ip-sm-gw"),
    # SendRoutingInfoSM: invoked by the SMS-GMSC / IP-SM-GW.
    ("nudm-uecm", "/{ueId}/registrations/send-routing-info-sm"),
    # NWDAF's own registration resource.
    ("nudm-uecm", "/{ueId}/registrations/nwdaf-registrations"),
    ("nudm-uecm", "/{ueId}/registrations/nwdaf-registrations/{nwdafRegistrationId}"),
    # P-CSCF restoration trigger: not an AMF operation (the AMF is the notified
    # party, it supplies "pcscfRestorationCallbackUri" in its own registration).
    ("nudm-uecm", "/restore-pcscf"),
])

FORBIDDEN_METHODS = frozenset([
    # The per-PDU-session SMF registration is created/updated/removed by the SMF
    # itself (Nudm_UECM_Registration from the SMF).  operations.md gives the AMF
    # only RetrieveSmfRegistration (GET) on this resource.
    ("nudm-uecm", "/{ueId}/registrations/smf-registrations/{pduSessionId}", "PUT"),
    ("nudm-uecm", "/{ueId}/registrations/smf-registrations/{pduSessionId}", "PATCH"),
    ("nudm-uecm", "/{ueId}/registrations/smf-registrations/{pduSessionId}", "DELETE"),
])


def build(train_normal):
    """Ignore train_normal entirely.  Return the specification tables."""
    compiled = {}
    for api, paths in API_PATHS.items():
        compiled[api] = [
            (tuple(t.strip("/").split("/")), t, methods) for t, methods in paths.items()
        ]
    return {
        "hops": LEGITIMATE_HOPS,
        "to_udm": HOPS_TOWARD_UDM,
        "to_amf": HOPS_TOWARD_AMF,
        "versions": SERVICE_VERSION,
        "templates": compiled,
        "req_query": REQUIRED_QUERY,
        "req_body": REQUIRED_BODY,
        "forbidden_res": FORBIDDEN_RESOURCES,
        "forbidden_meth": FORBIDDEN_METHODS,
    }


def _nf(value):
    """Map a wire NF label onto AMF / UDM / SCP, 'OTHER', or None if unreadable."""
    if not isinstance(value, str):
        return None
    v = value.strip().upper()
    if not v:
        return None
    for name in ("AMF", "UDM", "SCP"):
        if v == name:
            return name
    for name in ("SCP", "AMF", "UDM"):
        if name in v:
            return name
    return "OTHER"


def _split_path(path):
    """Return (resource_segments, query_keys, api_name, api_version) or None."""
    p = path.split("#", 1)[0]
    p, _, query = p.partition("?")
    keys = set()
    for part in query.split("&"):
        if part:
            keys.add(part.split("=", 1)[0])
    segs = [s for s in p.split("/") if s != ""]
    for i, seg in enumerate(segs):
        if seg in SERVICE_VERSION:
            version = segs[i + 1] if i + 1 < len(segs) else None
            return tuple(segs[i + 2:]), keys, seg, version
    return (), keys, None, None


def _match(segments, compiled):
    """Best-matching template: the one agreeing on the most literal segments."""
    best, best_score = None, -1
    for tsegs, template, methods in compiled:
        if len(tsegs) != len(segments):
            continue
        score = 0
        ok = True
        for t, s in zip(tsegs, segments):
            if t.startswith("{") and t.endswith("}"):
                if s == "":
                    ok = False
                    break
            elif t != s:
                ok = False
                break
            else:
                score += 1
        if ok and score > best_score:
            best, best_score = (template, methods), score
    return best


def detect(event, ctx):
    if not isinstance(event, dict):
        return False

    src = _nf(event.get("src_nf"))
    dst = _nf(event.get("dst_nf"))

    # C1 -- hop the deployment does not allow.
    if src is not None and dst is not None:
        if (src, dst) not in ctx["hops"]:
            return True

    path = event.get("path")
    if not isinstance(path, str) or not path:
        return False

    segments, query_keys, api, version = _split_path(path)
    hop = (src, dst) if (src is not None and dst is not None) else None
    toward_udm = hop is not None and hop in ctx["to_udm"]
    toward_amf = hop is not None and hop in ctx["to_amf"]

    if api is None:
        # C2 -- a request from the AMF to the UDM that does not address either of
        # the two services this interface exposes.
        if toward_udm:
            return True
        return False

    # C3 -- role inversion: the producer's own service API invoked in the
    # UDM -> AMF direction.
    if toward_amf:
        return True

    # C4 -- API version other than the one the service definition fixes.
    if version != ctx["versions"][api]:
        return True

    hit = _match(segments, ctx["templates"][api])

    # C5 -- resource path not defined in this service's OpenAPI paths:.
    if hit is None:
        return True
    template, methods = hit

    # C6 -- resource tree whose service consumer is another network function.
    if (api, template) in ctx["forbidden_res"]:
        return True

    method = event.get("method")
    if not isinstance(method, str) or not method.strip():
        return False
    method = method.strip().upper()

    # C7 -- method the resource does not define.
    if method not in methods:
        return True

    # C8 -- method on this resource that belongs to another consumer.
    if (api, template, method) in ctx["forbidden_meth"]:
        return True

    # C9 -- required query parameter absent.
    for name in ctx["req_query"].get((api, template, method), ()):
        if name not in query_keys:
            return True

    # C10 -- required body field absent (only when a body is actually observed).
    required = ctx["req_body"].get((api, template, method))
    if required:
        raw = event.get("raw_body")
        if isinstance(raw, str) and raw.strip():
            try:
                body = json.loads(raw)
            except Exception:
                body = None
            if isinstance(body, dict):
                for name in required:
                    if name not in body:
                        return True

    return False


EVIDENCE = """
N8 (AMF <-> UDM).  Every condition is decided from the single request in front of
detect(); ctx holds only tables transcribed from the specification.  No window,
count, rate, ratio, interval or timeout appears anywhere, and no state is carried
between events.  build() ignores train_normal.

C1  Illegitimate hop.
    deployment.md, "Communication model": "Every request on this interface is
    relayed by the SCP, so exactly one end of a hop is the SCP.  The legitimate
    hops are therefore AMF -> SCP, SCP -> AMF, UDM -> SCP, SCP -> UDM (plus
    SCP -> SCP ...)".  Any other (src_nf, dst_nf) pair - a direct AMF -> UDM hop
    that bypasses the SCP, or any third network function at either end - is a hop
    the deployment does not have.  Skipped when either endpoint is null.

C2  AMF -> UDM request that is not addressed to a service of this interface.
    deployment.md: "This interface carries AMF <-> UDM".  operations.md, the
    "서비스" column: the only services 3GPP defines between these two on this
    interface are Nudm_SDM and Nudm_UECM.  Their API names and versions are fixed
    by servers[0].url of each definition: '{apiRoot}/nudm-sdm/v2'
    (TS29503_Nudm_SDM.yaml) and '{apiRoot}/nudm-uecm/v1'
    (TS29503_Nudm_UECM.yaml).  A request travelling toward the UDM whose path
    contains neither API name addresses some other producer's API.
    Only applied in the AMF -> UDM direction: in the UDM -> AMF direction the
    target is a consumer-chosen callback URI (SdmSubscription.callbackReference,
    Amf3GppAccessRegistration.deregCallbackUri), whose shape the specification
    does not fix, so nothing is asserted about it.

C3  Producer/consumer role inversion.
    TS29503_Nudm_SDM.yaml and TS29503_Nudm_UECM.yaml define these APIs as exposed
    *by* the UDM (servers[0].url = the UDM's apiRoot; security: oAuth2 scopes
    nudm-sdm / nudm-uecm held by the consumer).  operations.md lists every
    operation with direction "AMF->UDM".  A request carrying a /nudm-sdm/ or
    /nudm-uecm/ resource path on a hop running UDM -> SCP or SCP -> AMF has the
    producer invoking its own API against the consumer.

C4  Wrong API version.
    servers[0].url: nudm-sdm is served at v2, nudm-uecm at v1.  A /nudm-sdm/v1/,
    /nudm-uecm/v2/, /nudm-sdm/v3/ ... path addresses a version this service
    definition does not serve.

C5  Path not defined in the service's OpenAPI paths:.
    The resource part after {apiRoot}/<api>/<version> is matched against the
    complete paths: list of the corresponding file (38 templates in
    TS29503_Nudm_SDM.yaml, 17 in TS29503_Nudm_UECM.yaml), literal segments
    compared exactly and {supi} / {ueId} / {subscriptionId} / {pduSessionId} /
    {sharedDataId} / {nwdafRegistrationId} treated as one non-empty segment each.
    No template matching the segment count and literals means the resource does
    not exist in this API.  Cross-checked with TS 29.500 clause 5.2.7.2, which
    states that a path segment of an "apiSpecificResourceUriPart" that "neither
    matches the format of an expected known variable part nor matches the name of
    an expected fixed part" is rejected (RESOURCE_URI_STRUCTURE_NOT_FOUND).

C6  Resource tree belonging to a different service consumer.
    The AMF is not the consumer of these UDM resources, so they are not this
    interface's to touch:
      /nudm-sdm/v2/{supi}/sm-data - Session Management Subscription data is
        retrieved by the SMF: TS 23.502 clause 4.3.2.2.1 step 4 ("SMF retrieves
        the Session Management Subscription data using Nudm_SDM_Get"); the
        SMF <-> UDM reference point is N10 (TS 23.501 clause 4.2.6).
      /nudm-sdm/v2/{supi}/sms-mng-data - TS 23.501 clause 4.4.2.2: "N21:
        Reference point for SMS Function address registration management and SMS
        Management Subscription data retrieval between SMS Function and UDM";
        TS 23.502 clause 4.13.3.1 step 7b-7c ("SMSF retrieves SMS Management
        Subscription data ... using Nudm_SDM_Get").  Not N8, and no SMSF is
        deployed (deployment.md, "Network functions deployed").
        Note the neighbouring /{supi}/sms-data and /{supi}/ue-context-in-smsf-data
        are deliberately NOT forbidden: TS 23.501 clause 4.4.2.2 puts SMS
        Subscription data retrieval on N8 and TS 23.502 clause 4.13.3.1 step 2
        has the AMF retrieve both.
      /nudm-sdm/v2/{ueId}/id-translation-result - identifier translation is
        invoked by the NEF: TS 23.502 clauses 4.13.2/4.15 ("The NEF invokes
        Nudm_SDM_Get (Identifier Translation, GPSI ...)").  No NEF is deployed.
      /nudm-sdm/v2/group-data/group-identifiers - group identifier translation,
        likewise invoked by the NEF (TS 23.502: "the NEF requests to translate the
        External Group Identifier into the Internal Group Identifier using
        Nudm_SDM_Get (Group Identifier Translation ...)").
      /nudm-uecm/v1/{ueId}/registrations/smsf-3gpp-access and
      /nudm-uecm/v1/{ueId}/registrations/smsf-non-3gpp-access - the SMSF's own
        registration resource (TS 23.502 clause 4.13.3.1: "the UDM receives the
        Nudm_UECM_Registration service from SMSF"); N21, and no SMSF is deployed.
      /nudm-uecm/v1/{ueId}/registrations/ip-sm-gw - the IP-SM-GW's own
        registration resource; no IP-SM-GW is deployed.
      /nudm-uecm/v1/{ueId}/registrations/send-routing-info-sm - OpenAPI summary
        "Retreive addressing information for SMS delivery", consumed by the
        SMS-GMSC / IP-SM-GW; neither is deployed.
      /nudm-uecm/v1/{ueId}/registrations/nwdaf-registrations[/{id}] - the NWDAF's
        own registration resource; no NWDAF is deployed.
      /nudm-uecm/v1/restore-pcscf - OpenAPI summary "Trigger the Restoration of
        the P-CSCF".  The AMF is the notified party here, not the invoker: it
        supplies "pcscfRestorationCallbackUri" in its own registration body
        (Amf3GppAccessRegistration).  No IMS/P-CSCF function is deployed.
    Deliberately not listed, because the AMF *is* a legitimate consumer of them
    even though operations.md does not enumerate them: /{supi}/trace-data,
    /{supi}/lcs-mo-data (TS 23.502 clause 4.2.2.2.2 step 14b), /{supi}/sms-data,
    /{supi}/ue-context-in-smsf-data (TS 23.502 clause 4.13.3.1 step 2),
    the am-data/*-ack resources and /{ueId}/registrations/amf-3gpp-access/
    pei-update and .../roaming-info-update (AMF-invoked per TS 23.502
    clause 4.2.2.2.2).

C7  Method the resource does not define.
    Taken from the method keys under each entry of paths:.  E.g. amf-3gpp-access
    defines put/patch/get only, so a DELETE there is undefined - consistent with
    operations.md, which performs deregistration through
    "Update3GppRegistration (PATCH) ... 또는 purgeFlag로 등록해제(purge)".  Every
    /nudm-sdm/v2/{supi}/<dataset> resource defines get only, so any write method
    on subscriber data is undefined.  TS 29.500 clause 5.2.7.2: a request using an
    HTTP method not supported by the target resource is rejected with "405 Method
    Not Allowed".  Skipped when method is null.

C8  Method on a shared resource that belongs to another consumer.
    PUT / PATCH / DELETE on
    /nudm-uecm/v1/{ueId}/registrations/smf-registrations/{pduSessionId}: the
    per-PDU-session registration is created and removed by the SMF itself
    (TS 23.502 clause 4.3.2.2.1 step 16c: "the SMF registers with the UDM using
    Nudm_UECM_Registration (SUPI, DNN, ... PDU Session ID ...)"), over N10.
    operations.md grants the AMF exactly one operation on this resource:
    "RetrieveSmfRegistration (GET, /{pduSessionId})".

C9  Required query parameter absent.
    Parameters declared `in: query` with `required: true`:
      GET /nudm-sdm/v2/{supi}          - "dataset-names"
        (TS29503_Nudm_SDM.yaml, /{supi} get parameters)
      GET /nudm-sdm/v2/shared-data     - "shared-data-ids"
      GET /nudm-uecm/v1/{ueId}/registrations - "registration-dataset-names"
        (TS29503_Nudm_UECM.yaml, /{ueId}/registrations get parameters)
    TS 29.500 clause 5.2.7.2, MANDATORY_QUERY_PARAM_MISSING: "Query parameter
    which is defined as mandatory ... is not included in the URI of the request"
    -> 400 Bad Request.  Presence only is checked; no value, length or count.

C10 Required request-body field absent.
    Applied only when raw_body is present and parses to a JSON object - schema.md
    notes raw_body is usually null, and a body that is not observed is not
    evidence.  `required:` lists transcribed verbatim:
      POST .../sdm-subscriptions      SdmSubscription.required =
        [nfInstanceId, callbackReference, monitoredResourceUris]
      PUT  .../registrations/amf-3gpp-access  Amf3GppAccessRegistration.required =
        [amfInstanceId, deregCallbackUri, guami, ratType]
      PATCH .../registrations/amf-3gpp-access
        Amf3GppAccessRegistrationModification.required = [guami]
      PUT  .../registrations/amf-non-3gpp-access
        AmfNon3GppAccessRegistration.required =
        [amfInstanceId, imsVoPs, deregCallbackUri, guami, ratType]
      PATCH .../registrations/amf-non-3gpp-access
        AmfNon3GppAccessRegistrationModification.required = [guami]
    TS 29.500 clause 5.2.7.2, MANDATORY_IE_MISSING: "A mandatory IE (within the
    JSON body ...) for an HTTP method is not included in the request".

Deliberately not asserted
  - user_agent.  schema.md: it is what the sender writes about itself and nobody
    validates it; and since the SCP relays every request, the name on an
    SCP -> UDM hop is not the name of the SCP.  Nothing about it can be forbidden.
  - Enum membership for "dataset-names" / "registration-dataset-names" values.
    DataSetName and RegistrationDataSetName are anyOf[enum, free string], the
    3GPP forward-compatibility pattern; an unlisted value is explicitly allowed.
  - "minItems: 2" on DatasetNames / RegistrationDatasetNames - that is a number.
  - Absence of a body on an operation whose requestBody is `required: true`.
    schema.md says raw_body is usually null even for normal requests, so a null
    body is missing observation, not a missing body.
  - Response codes, HTTP headers (including 3gpp-Sbi-*), addresses and ports:
    schema.md states they are not in this stream.
"""
