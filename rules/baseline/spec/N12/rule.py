# N12(AMF↔AUSF, Nausf_UEAuthentication) 인터페이스의 무상태·무수치 침입 탐지 규칙
"""
N12 stateless, number-free conformance rule.

Every condition below is a statement of the form "the specification or the
deployment forbids this", decidable from a single request.  No thresholds, no
windows, no counters, no memory between events.  ``build`` ignores its argument
entirely; all tables are literals transcribed from the documents in this
workspace.  See EVIDENCE at the bottom for the source of each condition.
"""

import json
import re

IFACE = "N12"


# --------------------------------------------------------------------------
# Tables transcribed from the specification (see EVIDENCE)
# --------------------------------------------------------------------------

# deployment.md, "Communication model": the only legitimate hops on N12.
ALLOWED_HOPS = frozenset({
    ("AMF", "SCP"),
    ("SCP", "AMF"),
    ("AUSF", "SCP"),
    ("SCP", "AUSF"),
    ("SCP", "SCP"),
})

# TS 29.510 Table 6.1.6.3.3-1 NFType values, referenced by TS 29.500
# clause 5.2.2.2 NOTE 1 as the permitted content of the User-Agent header.
# Short/ambiguous tokens ("AF", "RH", "AMP", "DRA") are deliberately omitted so
# that substring recognition cannot misfire.
NF_TYPES = (
    "NSSAAF", "NWDAF", "TSCTSF", "N3IWF", "EASDF", "NSACF", "SMSF", "NSSF",
    "AUSF", "UDSF", "NSWOF", "PKMF", "SEPP", "GMLC", "UCMF", "SCEF", "AANF",
    "ADRF", "DCCF", "MFAF", "TNGF", "TWIF", "WAGF", "AMF", "SMF", "UDM",
    "UDR", "NRF", "NEF", "PCF", "SCP", "UPF", "BSF", "CHF", "LMF", "HSS",
    "MME", "CEF",
)
# longest-first, so "SMSF" is preferred over "SMF" when both would match
_NF_BY_LEN = tuple(sorted(NF_TYPES, key=len, reverse=True))

# TS 29.509 v20.0.0 (spec/openapi/TS29509_Nausf_UEAuthentication.yaml)
# servers: '{apiRoot}/nausf-auth/v1'  ->  API name of the only service on N12.
API_NAME = "nausf-auth"
_APIVERSION_RE = re.compile(r"^v[0-9]+$")          # TS 29.501 clause 4.4 form

# paths: + the HTTP methods each resource defines.  "*" is a path template
# variable ({authCtxId}).
RESOURCES = {
    ("ue-authentications",):                          frozenset({"POST"}),
    ("ue-authentications", "deregister"):             frozenset({"POST"}),
    ("ue-authentications", "*", "5g-aka-confirmation"): frozenset({"PUT", "DELETE"}),
    ("ue-authentications", "*", "eap-session"):       frozenset({"POST", "DELETE"}),
    ("rg-authentications",):                          frozenset({"POST"}),
    ("prose-authentications",):                       frozenset({"POST"}),
    ("prose-authentications", "*", "prose-auth"):     frozenset({"POST", "DELETE"}),
}

# TS 29.500 clause 6.9: OPTIONS may be sent by a consumer against any resource
# of a producer, even though the OpenAPI file does not list it.  It is
# therefore never a method violation.
METHOD_EXEMPT = frozenset({"OPTIONS"})

# requestBody schema "required:" lists, per (resource template, method).
REQUIRED_BODY_FIELDS = {
    (("ue-authentications",), "POST"):
        ("supiOrSuci", "servingNetworkName"),                 # AuthenticationInfo
    (("ue-authentications", "deregister"), "POST"):
        ("supi",),                                            # DeregistrationInfo
    (("ue-authentications", "*", "5g-aka-confirmation"), "PUT"):
        ("resStar",),                                         # ConfirmationData
    (("ue-authentications", "*", "eap-session"), "POST"):
        ("eapPayload",),                                      # EapSession
    (("rg-authentications",), "POST"):
        ("suci", "authenticatedInd"),                         # RgAuthenticationInfo
    (("prose-authentications",), "POST"):
        ("relayServiceCode", "nonce1", "servingNetworkName"),  # ProSeAuthenticationInfo
    (("prose-authentications", "*", "prose-auth"), "POST"):
        ("eapPayload",),                                      # ProSeEapSession
}

# Methods whose resources define no requestBody at all.
NO_BODY_METHODS = frozenset({"DELETE"})

_HEX_RE = re.compile(r"[A-Fa-f0-9]+\Z")
_DIGITS_RE = re.compile(r"[0-9]+\Z")
_B64_RE = re.compile(r"[A-Za-z0-9+/=_\-\s]*\Z")     # OpenAPI "format: byte"
_PCT_RE = re.compile(r"%(?![0-9A-Fa-f][0-9A-Fa-f])")

AUTH_RESULT_ENUM = frozenset({
    "AUTHENTICATION_SUCCESS", "AUTHENTICATION_FAILURE", "AUTHENTICATION_ONGOING",
})

# Characters that TS 29.500 clause 5.2.10.2 says "shall" be percent-encoded
# inside a URI component, plus the characters RFC 3986 does not allow in a URI
# at all.  "/" and "?" are excluded here because they are consumed as the
# structural delimiters before this check runs; "+" is excluded because
# clause 5.2.10.2 permits it as an escaped SPACE.
FORBIDDEN_PATH_CHARS = frozenset('!#$&\'()*,:;=@[]"{} <>^`|\\')


def _typed(kind, *extra):
    return (kind,) + extra


# field name -> declared JSON type in TS 29.509 components.schemas.
# "str"      : type: string
# "str?"     : type: string, nullable: true
# "bool"     : type: boolean
# "list"     : type: array
FIELD_TYPES = {
    # AuthenticationInfo / ProSeAuthenticationInfo
    "supiOrSuci": "str", "servingNetworkName": "str", "pei": "str",
    "udmGroupId": "str", "routingIndicator": "digits", "cellCagInfo": "list",
    "n5gcInd": "bool", "nswoInd": "bool", "disasterRoamingInd": "bool",
    "onboardingInd": "bool", "aun3Ind": "bool",
    "supportedFeatures": "str",
    # DeregistrationInfo / RgAuthenticationInfo
    "supi": "str", "suci": "str", "authenticatedInd": "bool",
    # ConfirmationData
    "resStar": "hex?",
    # EapSession / ProSeEapSession
    "eapPayload": "b64?", "kSeaf": "hex", "msk": "hex", "knrProSe": "hex",
    "authResult": "authresult", "authType": "str",
    "nonce1": "b64?", "nonce2": "b64?",
    "relayServiceCode": "str", "5gPrukId": "str", "hxresStar": "hex",
    "_links": "dict",
}


def build(train_normal):
    """Ignore train_normal.  Return the tables detect() needs."""
    return {
        "hops": ALLOWED_HOPS,
        "nf_types": _NF_BY_LEN,
        "api_name": API_NAME,
        "resources": RESOURCES,
        "required_body": REQUIRED_BODY_FIELDS,
        "field_types": FIELD_TYPES,
    }


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _nf(value, nf_types):
    """Map a wire NF label onto an NF type, or None if unrecognisable."""
    if not isinstance(value, str):
        return None
    v = value.strip().upper()
    if not v:
        return None
    if v in nf_types:
        return v
    for tok in re.split(r"[^A-Z0-9]+", v):
        if tok in nf_types:
            return tok
    for t in nf_types:
        if t in v:
            return t
    return None


def _ua_nf_types(ua, nf_types):
    """NF type tokens that appear in a self-declared User-Agent string."""
    if not isinstance(ua, str):
        return frozenset()
    u = ua.upper()
    return frozenset(t for t in nf_types if t in u)


def _match_resource(segments, resources):
    """Return the matching path template, or None."""
    for tmpl in resources:
        if len(tmpl) != len(segments):
            continue
        for want, got in zip(tmpl, segments):
            if want == "*":
                if not got:
                    break
            elif want != got:
                break
        else:
            return tmpl
    return None


def _bad_value(name, value, field_types):
    """True if value contradicts the declared type of that field."""
    kind = field_types.get(name)
    if kind is None:
        return False                       # unknown / vendor IE: not our business
    nullable = kind.endswith("?")
    base = kind[:-1] if nullable else kind
    if value is None:
        return not nullable
    if base == "bool":
        return not isinstance(value, bool)
    if base == "list":
        return not isinstance(value, list)
    if base == "dict":
        return not isinstance(value, dict)
    if base == "authresult":
        return not (isinstance(value, str) and value in AUTH_RESULT_ENUM)
    # the remaining kinds are all "type: string"
    if isinstance(value, bool) or not isinstance(value, str):
        return True
    if base == "hex":
        return _HEX_RE.match(value) is None
    if base == "digits":
        return _DIGITS_RE.match(value) is None
    if base == "b64":
        return _B64_RE.match(value) is None
    return False


# --------------------------------------------------------------------------
# detect
# --------------------------------------------------------------------------

def detect(event, ctx):
    """True if this single request is not something N12 can legitimately carry."""
    if not isinstance(event, dict):
        return False

    iface = event.get("iface")
    if isinstance(iface, str) and iface.strip().upper() != IFACE:
        return False                        # not this interface's to judge

    nf_types = ctx["nf_types"]

    # ---- C1  hop not permitted by the deployment --------------------------
    src = _nf(event.get("src_nf"), nf_types)
    dst = _nf(event.get("dst_nf"), nf_types)
    if src is not None and dst is not None:
        if (src, dst) not in ctx["hops"]:
            return True

    # ---- C2  self-declared originator is a third NF type ------------------
    ua_nfs = _ua_nf_types(event.get("user_agent"), nf_types)
    if ua_nfs:
        if not (ua_nfs & {"AMF", "SCP", "AUSF"}):
            return True
        if src == "AMF" and not (ua_nfs & {"AMF", "SCP"}):
            return True

    method = event.get("method")
    method = method.strip().upper() if isinstance(method, str) else None

    # ---- C3  CONNECT is forbidden under indirect communication ------------
    if method == "CONNECT":
        return True

    path = event.get("path")
    if not isinstance(path, str) or not path.strip():
        return False                        # cannot see what the rest needs

    raw_path = path.strip()
    qpos = raw_path.find("?")
    uri_path = raw_path[:qpos] if qpos >= 0 else raw_path

    # ---- C4  characters that shall be percent-encoded in a URI component --
    for ch in uri_path:
        if ch in FORBIDDEN_PATH_CHARS:
            return True
    if _PCT_RE.search(uri_path):
        return True

    segments = [s for s in uri_path.split("/") if s != ""]

    # ---- C5  a service other than nausf-auth, or a malformed API root -----
    api = ctx["api_name"]
    if api not in segments:
        return True
    i = segments.index(api)
    rest = segments[i + 1:]
    if not rest or _APIVERSION_RE.match(rest[0]) is None:
        return True
    rest = rest[1:]

    # ---- C6 deleted: the path table is not closed (see EVIDENCE) ---------
    # This deployment issues requests under /nausf-auth/v1/ whose resource the
    # OpenAPI file does not define, so "no other path exists" is not a claim
    # this rule may make.  A resource the file does not define also has no
    # method list, no requestBody and no schema, so nothing below is decidable
    # about it either.
    tmpl = _match_resource(rest, ctx["resources"])
    if tmpl is None:
        return False

    # ---- C7  method the resource at that path does not define -------------
    # Reached only for a resource the OpenAPI file does define.
    if method is not None and method not in METHOD_EXEMPT:
        if method not in ctx["resources"][tmpl]:
            return True

    # ---- body-derived conditions ------------------------------------------
    body = event.get("raw_body")
    if not isinstance(body, str):
        return False                        # body not observed: decide nothing
    stripped = body.strip()
    if stripped in ("", "null", "{}", "[]") and method in NO_BODY_METHODS:
        return False
    if not stripped:
        return False

    # ---- C8  payload on a method whose resource defines no requestBody ----
    if method in NO_BODY_METHODS:
        return True

    # ---- C9  request body that is not a JSON object -----------------------
    if stripped[0] != "{":
        return True
    try:
        doc = json.loads(stripped)
    except Exception:
        return False                        # possibly truncated capture
    if not isinstance(doc, dict):
        return True

    # ---- C10  required body field absent ----------------------------------
    for name in ctx["required_body"].get((tmpl, method), ()):
        if name not in doc:
            return True

    # ---- C11  body field contradicting its declared type ------------------
    field_types = ctx["field_types"]
    for name, value in doc.items():
        if _bad_value(name, value, field_types):
            return True

    return False


EVIDENCE = """
N12 = AMF <-> AUSF, one service: Nausf_UEAuthentication (operations.md, NF pair
table; TS 23.502 Table 5.2.10.1-1 lists Nausf_UEAuthentication with example
consumer "AMF").  Every condition below is checkable against one request alone;
none contains a threshold, window, count, rate or timeout, and detect() keeps
no state between events.  build() ignores train_normal - all tables are
literals transcribed from the documents named here.

Whenever a field the condition needs is missing or unreadable, detect returns
False.  In particular raw_body is usually null in this stream (data/schema.md),
so no condition treats an absent body as a missing body.

C1  Hop not permitted by the deployment.
    deployment.md, "Communication model": "Every request on this interface is
    relayed by the SCP, so exactly one end of a hop is the SCP.  The legitimate
    hops are therefore AMF -> SCP, SCP -> AMF, AUSF -> SCP, SCP -> AUSF (plus
    SCP -> SCP)."  Any other (src_nf, dst_nf) pair - AMF -> AUSF direct (SCP
    bypass), UDM -> AUSF, AUSF -> UDM, anything involving an NF that is not one
    of the two ends of this interface - cannot occur.  Fires only when both NF
    labels are recognisable as an NF type (TS 29.510 Table 6.1.6.3.3-1 values);
    an unrecognisable label decides nothing.

C2  Self-declared originator is a third NF type.
    TS 29.500 clause 5.2.2.2, Table 5.2.2.2-1, User-Agent row: "For Indirect
    communications, the User-Agent header in a request that is forwarded by the
    SCP ... shall identify the NF type of the original NF that issued the
    request (i.e. the SCP shall forward the header received in the incoming
    request)"; "The pattern of the content should start with the value of NF
    type ... or 'SCP'"; NOTE 1: the NF type value complies with the enumeration
    of TS 29.510 Table 6.1.6.3.3-1.  On N12 the original issuer is the AMF
    (TS 23.502 Table 5.2.10.1-1; operations.md), and the forwarder is the SCP
    (deployment.md).  Two sub-conditions:
      (a) the User-Agent names an NF type and names none of AMF / SCP / AUSF -
          e.g. "UDM", "NRF", "SMF", "NEF": no such NF can be the original
          issuer of a request on this interface;
      (b) src_nf is the AMF itself and the User-Agent names an NF type that is
          neither AMF nor SCP - the sender on the wire and the NF type it
          writes about itself contradict each other.
    A User-Agent that names no NF type at all (e.g. "Open5GS", "curl/8.4")
    decides nothing: clause 5.2.2.2 makes the format a "should".

C3  CONNECT.
    TS 29.500 clause 6.10.2 (Indirect communication, connection management):
    "HTTP CONNECT requests shall not be used for Indirect Communication
    models."  This deployment is indirect - every request is relayed by the SCP
    (deployment.md).

C4  Characters that shall be percent-encoded in a URI component.
    TS 29.500 clause 5.2.10.2: "When a URI is composed in the 3GPP 5G APIs, the
    different components (e.g. path segments, values of query parameters, etc.)
    shall percent-encode the following 'reserved' characters": ! # $ & ' ( ) *
    + , / : ; = ? @ [ ]; and "The following characters ... shall be
    percent-encoded": " % { }; and "SPACE ... shall be escaped".  Applied to
    the path only (the query string is not checked - see the note on C6).
    "/" and "?" are the structural delimiters and are consumed before the
    check; "+" is excluded because the same clause allows it as an escaped
    SPACE.  Also flagged: a "%" not followed by two hex digits, which is not a
    percent-escape, and the characters < > ^ ` | \\ which IETF RFC 3986
    (referenced by that clause) does not allow in a URI at all.

C5  A service other than nausf-auth.
    TS29509_Nausf_UEAuthentication.yaml, servers: "{apiRoot}/nausf-auth/v1";
    TS 29.501 clause 4.4 URI structure {apiRoot}/{apiName}/{apiVersion}/...
    Nausf_UEAuthentication is the only service on N12 (operations.md).  A path
    with no "nausf-auth" segment, or whose segment after "nausf-auth" is not an
    apiVersion of the form v<major>, is not a request this interface carries.
    This covers the AUSF's other two APIs, Nausf_SoRProtection and
    Nausf_UPUProtection: TS 23.502 Table 5.2.10.1-1 gives their consumer as the
    UDM, not the AMF, so their resource trees do not belong on N12.  Segments
    before "nausf-auth" are tolerated as a deployment-specific apiRoot prefix
    (TS 29.501 clause 4.4).

C6  DELETED - "the path is not one the OpenAPI defines" is not a violation.
    Previously this condition fired whenever the part of the path after
    {apiRoot}/nausf-auth/v<n>/ matched none of the seven templates in
    TS29509_Nausf_UEAuthentication.yaml paths:.  This deployment's ordinary
    traffic includes a GET health probe on a path under this API root that the
    OpenAPI file does not define, so the condition fired on ordinary traffic.
    Checked before deleting:
      - the probe path is not in this service's paths: (the seven templates
        still listed in RESOURCES are the file's complete list);
      - no resource in this file defines GET - only post, put and delete keys
        appear anywhere under paths:;
      - operations.md lists no GET and no probe operation for AMF->AUSF.
    So the specification neither defines this request nor forbids it: nothing
    in TS 29.509, TS 29.500 or TS 23.502 says a deployment may not expose an
    additional path under its own API root, and TS 29.500 clause 5.2.7.2 only
    tells the *producer* to answer 404 - it does not make the request illegal
    for a third party to observe.  A rule may not assert "this cannot happen"
    about something this core does every day, and the next deployment's probe
    path will be spelled differently, so no exception is carved for the path
    that was observed - the condition itself is gone.
    Consequence for the conditions below: a resource the OpenAPI file does not
    define also has no method list, no requestBody and no attribute schema, so
    C7 through C11 are undecidable for it and detect() returns False as soon as
    the path matches no template.  Their domain is therefore exactly what it
    was before - the seven defined resources - and none of them was widened by
    this deletion.
    Note on query strings (unchanged): none of these operations defines any
    "in: query" parameter, but TS 29.500 clause 5.2.9 lets a producer simply
    ignore unsupported query parameters, so an unknown query parameter is NOT
    treated as a violation.  The query string is stripped before matching.

C7  Method the resource at that path does not define.
    Reached only for one of the seven resources the file does define (see C6).
    Same file, the method keys under each path: POST on /ue-authentications,
    POST on /ue-authentications/deregister, PUT and DELETE on
    .../5g-aka-confirmation, POST and DELETE on .../eap-session, POST on
    /rg-authentications, POST on /prose-authentications, POST and DELETE on
    .../prose-auth.  TS 29.500 clause 5.2.7.2: "If the NF supports the HTTP
    method for several resources in the API, but not for the target resource of
    a given HTTP request, the NF shall reject the request with the HTTP status
    code '405 Method Not Allowed'"; and an unsupported method is rejected with
    "501 Not Implemented".  OPTIONS is exempted: TS 29.500 clause 6.9.1 says
    "The OPTIONS method ... may be used by a NF Service Consumer to determine
    the communication options supported by a NF Service Producer for a target
    resource", so it is legitimate on any resource although the OpenAPI file
    does not list it.

C8  Payload on a method whose resource defines no requestBody.
    The four DELETE operations (Delete5gAkaAuthenticationResult,
    DeleteEapAuthenticationResult, DeleteProSeAuthenticationResult) declare
    parameters and responses but no requestBody at all, so a DELETE carrying an
    actual payload is not the defined operation.  An empty body, "null", "{}"
    or "[]" is treated as no payload.

C9  Request body that is not a JSON object.
    Every requestBody in this file declares exactly one media type,
    application/json, whose schema is an object (AuthenticationInfo,
    DeregistrationInfo, ConfirmationData, EapSession, RgAuthenticationInfo,
    ProSeAuthenticationInfo, ProSeEapSession - all "type: object").  A body
    whose first non-space character is not "{" is not a JSON object.  A body
    that starts with "{" but fails to parse decides nothing (it may be a
    truncated capture).

C10 Required body field absent.
    The "required:" lists in TS29509_Nausf_UEAuthentication.yaml
    components.schemas -
      AuthenticationInfo:      supiOrSuci, servingNetworkName
      DeregistrationInfo:      supi
      ConfirmationData:        resStar
      EapSession:              eapPayload
      RgAuthenticationInfo:    suci, authenticatedInd
      ProSeAuthenticationInfo: relayServiceCode, nonce1, servingNetworkName
      ProSeEapSession:         eapPayload
    mapped onto the operation that carries each schema.  Presence of the key is
    what is required; resStar, eapPayload and nonce1 are "nullable: true", so a
    null value is accepted.  TS 29.500 clause 5.2.7.2, MANDATORY_IE_MISSING:
    "A mandatory IE (within the JSON body ...) for an HTTP method is not
    included in the request" -> 400 Bad Request.

C11 Body field contradicting its declared type.
    Same components.schemas.  Declared in this file: resStar (ResStar, type
    string, pattern [A-Fa-f0-9], nullable), eapPayload (EapPayload, type string
    format byte, nullable), nonce1/nonce2 (type string format byte, nullable),
    kSeaf/msk/knrProSe/hxresStar (type string, hex pattern), suci (Suci, type
    string), authenticatedInd / n5gcInd / nswoInd / disasterRoamingInd /
    onboardingInd / aun3Ind (type boolean), routingIndicator (type string,
    with an anchored all-digits pattern - checked for digits only, never for
    length), cellCagInfo (type array),
    _links (type object), authResult (AuthResult, enum
    AUTHENTICATION_SUCCESS / AUTHENTICATION_FAILURE / AUTHENTICATION_ONGOING),
    authType (anyOf enum-or-plain-string, so only "is a string" is checked).
    Declared by $ref into TS29571_CommonData.yaml / TS29503_Nudm_UEAU.yaml (not
    present in this workspace, checked only for "is a string", which is the
    type of each of these common data types): supiOrSuci, supi, pei,
    servingNetworkName, udmGroupId, relayServiceCode, 5gPrukId,
    supportedFeatures.  Length constraints in the patterns are deliberately not
    checked - a length is a number.  Fields not listed above are ignored: no
    schema in this file sets additionalProperties: false, and TS 29.500
    clause 6.6 requires unknown IEs to be tolerated for forward compatibility,
    so an unrecognised attribute is never a violation.

Conditions deliberately NOT written, because the documents do not forbid them:
  - /rg-authentications and /prose-authentications traffic.  operations.md says
    only that FN-RG and ProSe are "possibly unused" in this environment
    ("미사용 가능성").  A possibility of being unused is not a prohibition, and
    both operations are defined in the OpenAPI as AMF -> AUSF operations.
  - /ue-authentications/deregister, which the operations.md table omits but the
    OpenAPI file defines as a POST resource of this service.
  - Unknown query parameters (TS 29.500 clause 5.2.9 permits ignoring them) and
    unknown body IEs (TS 29.500 clause 6.6, extensibility).
  - A path under this API root that the OpenAPI file does not define: this
    deployment health-probes such a path, and no document in this workspace
    forbids a deployment from exposing one.  See C6.
  - Anything requiring a response code, a header, an address, or a second event
    to evaluate: none of those are in the event schema (data/schema.md), and a
    second event would be memory.
"""
