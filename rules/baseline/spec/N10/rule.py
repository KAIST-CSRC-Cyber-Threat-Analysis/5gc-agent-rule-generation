# N10(SMF<->UDM) SBI 요청 한 건만 보고 규격 위반을 판정하는 무상태·무수치 침입탐지 규칙
"""
N10 invariant rule.

Every condition below is derived from the specification documents shipped with this
task, never from traffic.  There is no window, no count, no rate, no threshold and no
state carried between events: detect() looks at exactly one event and nothing else.
build() ignores its argument entirely; the tables are literals transcribed from
spec/openapi/*.yaml, spec/text/*.txt, deployment.md and operations.md.

See EVIDENCE at the bottom of the file for the clause behind each condition.
"""

import json
from urllib.parse import unquote, unquote_plus

IFACE = "N10"

# --------------------------------------------------------------------------- #
# Deployment facts (deployment.md)
# --------------------------------------------------------------------------- #

# deployment.md, "Communication model": every request is relayed by the SCP, so exactly
# one end of a hop is the SCP.  These are the only hops the operator built.
LEGIT_HOPS = {
    ("SMF", "SCP"),
    ("SCP", "SMF"),
    ("UDM", "SCP"),
    ("SCP", "UDM"),
    ("SCP", "SCP"),   # the proxy probing itself
}

# Hops on which a request is travelling towards the UDM (the producer of both services).
TOWARD_UDM = {("SMF", "SCP"), ("SCP", "UDM")}
# Hops on which a request is travelling away from the UDM (UDM-originated notifications).
FROM_UDM = {("UDM", "SCP"), ("SCP", "SMF")}

# TS 23.501 clause 4.2.7: "N10: Reference point between the UDM and the SMF."
N10_NFS = {"SMF", "UDM", "SCP"}

# NF type enumeration, TS 29.510 table 6.1.6.3.3-1, referenced by TS 29.500
# table 5.2.2.1-1 NOTE 1 as the permitted content of the User-Agent header.
# Only well-known values are listed; an unrecognised token is never treated as a
# violation (the enumeration is extensible).
NF_TYPES = {
    "NRF", "UDM", "AMF", "SMF", "AUSF", "NEF", "PCF", "SMSF", "NSSF", "UDR",
    "LMF", "GMLC", "5G_EIR", "SEPP", "UPF", "N3IWF", "AF", "UDSF", "BSF", "CHF",
    "NWDAF", "PCSCF", "CBCF", "HSS", "UCMF", "SOR_AF", "SPAF", "MME", "SCSAS",
    "SCEF", "SCP", "NSSAAF", "ICSCF", "SCSCF", "DRA", "IMS_AS", "AANF",
    "5G_DDNMF", "NSACF", "MFAF", "EASDF", "DCCF", "MB_SMF", "TSCTSF", "ADRF",
    "GBA_BSF", "CEF", "MB_UPF", "NSWOF", "PKMF", "MNPF", "SMS_GMSC",
    "SMS_IWMSC", "MLF", "RANF", "PANF", "IP_SM_GW", "SEF", "TRUST_AF", "AIMF",
}

# --------------------------------------------------------------------------- #
# TS 29.500 facts
# --------------------------------------------------------------------------- #

# TS 29.500 table 5.2.7.1-1 enumerates the HTTP methods supported on SBI.
SBI_METHODS = {"DELETE", "GET", "PATCH", "POST", "PUT", "OPTIONS"}

# --------------------------------------------------------------------------- #
# OpenAPI facts (spec/openapi/TS29503_Nudm_SDM.yaml, TS29503_Nudm_UECM.yaml)
# --------------------------------------------------------------------------- #

SDM_API = "nudm-sdm"     # servers: '{apiRoot}/nudm-sdm/v2'
UECM_API = "nudm-uecm"   # servers: '{apiRoot}/nudm-uecm/v1'
N10_APIS = (SDM_API, UECM_API)

# Every entry under `paths:` of TS29503_Nudm_SDM.yaml, with the methods that path
# defines.  A path template is stored as its tuple of segments; "{x}" is a variable.
SDM_PATHS = {
    ("{supi}",): {"GET"},
    ("{supi}", "nssai"): {"GET"},
    ("{supi}", "ue-context-in-amf-data"): {"GET"},
    ("{supi}", "am-data"): {"GET"},
    ("{supi}", "am-data", "ecr-data"): {"GET"},
    ("{supi}", "smf-select-data"): {"GET"},
    ("{supi}", "ue-context-in-smf-data"): {"GET"},
    ("{supi}", "ue-context-in-smsf-data"): {"GET"},
    ("{supi}", "trace-data"): {"GET"},
    ("{supi}", "sm-data"): {"GET"},
    ("{supi}", "sms-data"): {"GET"},
    ("{supi}", "sms-mng-data"): {"GET"},
    ("{ueId}", "lcs-privacy-data"): {"GET"},
    ("{supi}", "lcs-mo-data"): {"GET"},
    ("{supi}", "lcs-bca-data"): {"GET"},
    ("{supi}", "lcs-subscription-data"): {"GET"},
    ("{supi}", "v2x-data"): {"GET"},
    ("{supi}", "prose-data"): {"GET"},
    ("{supi}", "5mbs-data"): {"GET"},
    ("{supi}", "uc-data"): {"GET"},
    ("{ueId}", "sdm-subscriptions"): {"POST"},
    ("{ueId}", "sdm-subscriptions", "{subscriptionId}"): {"DELETE", "PATCH"},
    ("{ueId}", "id-translation-result"): {"GET"},
    ("{supi}", "am-data", "sor-ack"): {"PUT"},
    ("{supi}", "am-data", "upu-ack"): {"PUT"},
    ("{supi}", "am-data", "subscribed-snssais-ack"): {"PUT"},
    ("{supi}", "am-data", "cag-ack"): {"PUT"},
    ("{supi}", "am-data", "update-sor"): {"POST"},
    ("shared-data",): {"GET"},
    ("shared-data-subscriptions",): {"POST"},
    ("shared-data-subscriptions", "{subscriptionId}"): {"DELETE", "PATCH"},
    ("group-data", "group-identifiers"): {"GET"},
    ("shared-data", "{sharedDataId}"): {"GET"},
    ("multiple-identifiers",): {"GET"},
    ("{supi}", "time-sync-data"): {"GET"},
    ("{supi}", "ranging-slpos-data"): {"GET"},
    ("{supi}", "a2x-data"): {"GET"},
    ("{ueId}", "rangingsl-privacy-data"): {"GET"},
}

# Every entry under `paths:` of TS29503_Nudm_UECM.yaml.
UECM_PATHS = {
    ("{ueId}", "registrations"): {"GET"},
    ("{ueId}", "registrations", "send-routing-info-sm"): {"POST"},
    ("{ueId}", "registrations", "amf-3gpp-access"): {"PUT", "PATCH", "GET"},
    ("{ueId}", "registrations", "amf-3gpp-access", "dereg-amf"): {"POST"},
    ("{ueId}", "registrations", "amf-3gpp-access", "pei-update"): {"POST"},
    ("{ueId}", "registrations", "amf-3gpp-access", "roaming-info-update"): {"POST"},
    ("{ueId}", "registrations", "amf-non-3gpp-access"): {"PUT", "PATCH", "GET"},
    ("{ueId}", "registrations", "smf-registrations"): {"GET"},
    ("{ueId}", "registrations", "smf-registrations", "{pduSessionId}"):
        {"PUT", "DELETE", "GET", "PATCH"},
    ("{ueId}", "registrations", "smsf-3gpp-access"): {"PUT", "DELETE", "GET", "PATCH"},
    ("{ueId}", "registrations", "smsf-non-3gpp-access"): {"PUT", "DELETE", "GET", "PATCH"},
    ("{ueId}", "registrations", "ip-sm-gw"): {"PUT", "DELETE", "GET"},
    ("restore-pcscf",): {"POST"},
    ("{ueId}", "registrations", "location"): {"GET"},
    ("{ueId}", "registrations", "nwdaf-registrations"): {"GET"},
    ("{ueId}", "registrations", "nwdaf-registrations", "{nwdafRegistrationId}"):
        {"PUT", "DELETE", "PATCH"},
    ("{ueId}", "registrations", "trigger-auth"): {"GET"},
}

API_PATHS = {SDM_API: SDM_PATHS, UECM_API: UECM_PATHS}

# --------------------------------------------------------------------------- #
# Consumer scoping (operations.md + TS 23.502)
# --------------------------------------------------------------------------- #

# Nudm_UECM resources the SMF is a consumer of.  operations.md lists Registration
# (PUT), UpdateSmfRegistration (PATCH), SmfDeregistration (DELETE) on
# /smf-registrations/{pduSessionId} and GetSmfRegistration (GET) on the collection.
# RetrieveSmfRegistration (GET on the individual resource) lives in the same
# resource tree and is allowed too.  Every other UECM tree belongs to the AMF,
# the SMSF, the IP-SM-GW, the NWDAF, the SMS-GMSC or the GMLC.
SMF_UECM_RESOURCES = {
    ("{ueId}", "registrations", "smf-registrations"),
    ("{ueId}", "registrations", "smf-registrations", "{pduSessionId}"),
}

# Nudm_SDM resources the SMF is a consumer of.
SMF_SDM_RESOURCES = {
    ("{supi}",),                                       # GetDataSets, see dataset-names check
    ("{supi}", "sm-data"),                             # operations.md GetSmData
    ("{supi}", "sdm-subscriptions"),                   # TS 23.502 4.3.2.2.1 step 4
    ("{ueId}", "sdm-subscriptions"),
    ("{ueId}", "sdm-subscriptions", "{subscriptionId}"),   # TS 23.502 4.3.4.2 step 14
    ("{supi}", "trace-data"),                          # TS 23.501 5.30.x, UDM -> SMF trace
    ("{supi}", "nssai"),                               # TS 23.502 Annex, SMF+PGW-C
    ("{supi}", "5mbs-data"),
    ("shared-data",),
    ("shared-data", "{sharedDataId}"),
    ("shared-data-subscriptions",),
    ("shared-data-subscriptions", "{subscriptionId}"),
}

# DataSetName enum values (TS29503_Nudm_SDM.yaml components.schemas.DataSetName)
# whose corresponding SDM resource is another consumer's.  Values not listed here
# (SM, TRACE, MBS, and any extension string) are never treated as a violation.
FOREIGN_DATASETS = {
    "AM", "SMF_SEL", "UEC_SMF", "UEC_SMSF", "SMS_SUB", "SMS_MNG",
    "LCS_PRIVACY", "LCS_MO", "LCS_SUB", "LCS_BCA", "UEC_AMF",
    "V2X", "PROSE", "UC", "A2X", "RANGINGSL_PRIVACY",
}

# requestBody `required: true` plus the schema's `required:` list, for the
# operations the SMF issues on this interface.
REQUIRED_BODY_FIELDS = {
    # SmfRegistration
    (UECM_API, ("{ueId}", "registrations", "smf-registrations", "{pduSessionId}"), "PUT"):
        ("smfInstanceId", "pduSessionId", "singleNssai", "plmnId"),
    # SmfRegistrationModification
    (UECM_API, ("{ueId}", "registrations", "smf-registrations", "{pduSessionId}"), "PATCH"):
        ("smfInstanceId",),
    # SdmSubscription
    (SDM_API, ("{ueId}", "sdm-subscriptions"), "POST"):
        ("nfInstanceId", "callbackReference", "monitoredResourceUris"),
}

# Query parameters marked `required: true` in the OpenAPI definition.
REQUIRED_QUERY_PARAMS = {
    (SDM_API, ("{supi}",), "GET"): ("dataset-names",),
    (UECM_API, ("{ueId}", "registrations"), "GET"): ("registration-dataset-names",),
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def _nf(value):
    """Resolve a wire NF name to an NF type from TS 29.510, or None if unrecognised."""
    if not isinstance(value, str):
        return None
    v = value.strip().upper()
    if not v:
        return None
    if v in NF_TYPES:
        return v
    # tolerate instance-style names such as "smf-1", "open5gs-udm", "scp.5gc.local"
    tokens = []
    cur = ""
    for ch in v:
        if ch.isalnum() or ch == "_":
            cur += ch
        else:
            if cur:
                tokens.append(cur)
            cur = ""
    if cur:
        tokens.append(cur)
    hits = [t for t in tokens if t in NF_TYPES]
    if len(hits) == 1:
        return hits[0]
    return None


def _ua_nf_type(user_agent):
    """Leading NF type token of a User-Agent, per TS 29.500 table 5.2.2.1-1."""
    if not isinstance(user_agent, str):
        return None
    head = user_agent.strip().split("-")[0].split("/")[0].split()[0:1]
    if not head:
        return None
    tok = head[0].upper()
    return tok if tok in NF_TYPES else None


def _split_request_target(path):
    """Return (segments, query) or None when the target cannot be read."""
    if not isinstance(path, str) or not path.strip():
        return None
    p = path.strip()
    for scheme in ("http://", "https://"):
        if p.lower().startswith(scheme):
            rest = p[len(scheme):]
            slash = rest.find("/")
            p = rest[slash:] if slash >= 0 else "/"
            break
    p = p.split("#", 1)[0]
    if "?" in p:
        p, query = p.split("?", 1)
    else:
        query = None
    segs = [unquote(s) for s in p.split("/") if s != ""]
    return segs, query


def _query_params(query):
    out = {}
    if not query:
        return out
    for part in query.split("&"):
        if not part:
            continue
        k, _, v = part.partition("=")
        out.setdefault(unquote_plus(k), []).append(unquote_plus(v))
    return out


def _locate_api(segs):
    """Find the {apiName}/{apiVersion} prefix (TS 29.501 clause 4.4.1).

    Returns (api, version, resource_segments) for the two N10 services,
    ("FOREIGN", name, None) for another 3GPP service API, or None.
    """
    lowered = [s.lower() for s in segs]
    for i, s in enumerate(lowered):
        if s in N10_APIS:
            ver = segs[i + 1] if i + 1 < len(segs) else None
            rest = segs[i + 2:] if i + 1 < len(segs) else []
            return s, ver, rest
    for i, s in enumerate(lowered):
        # 3GPP API names are "n" + NF name + "-" + service, e.g. nudm-ueau, nnrf-disc
        if (len(s) > 3 and s[0] == "n" and "-" in s
                and all(c.isalnum() or c == "-" for c in s)
                and s[1].isalpha()):
            head, _, tail = s.partition("-")
            if head[1:].isalpha() and tail and tail.replace("-", "").isalnum():
                return "FOREIGN", segs[i], None
    return None


def _is_version(seg):
    return isinstance(seg, str) and len(seg) > 1 and seg[0] == "v" and seg[1:].isdigit()


def _match_template(api, resource_segs):
    """Match resource segments against the OpenAPI path templates of `api`."""
    table = API_PATHS.get(api)
    if table is None:
        return None
    best = None
    best_literals = -1
    for tpl, methods in table.items():
        if len(tpl) != len(resource_segs):
            continue
        literals = 0
        ok = True
        for t, s in zip(tpl, resource_segs):
            if t.startswith("{") and t.endswith("}"):
                if s == "":
                    ok = False
                    break
            elif t != s:
                ok = False
                break
            else:
                literals += 1
        if ok and literals > best_literals:
            best_literals = literals
            best = (tpl, methods)
    return best


def _body_obj(raw_body):
    if not isinstance(raw_body, str) or not raw_body.strip():
        return None
    try:
        obj = json.loads(raw_body)
    except (ValueError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def _monitored_uri_resource(uri):
    """Resolve a monitoredResourceUri to an Nudm_SDM path template, or None."""
    if not isinstance(uri, str):
        return None
    parsed = _split_request_target(uri)
    if not parsed:
        return None
    segs, _ = parsed
    located = _locate_api(segs)
    if not located or located[0] != SDM_API:
        return None
    _, ver, rest = located
    if not _is_version(ver) or not rest:
        return None
    m = _match_template(SDM_API, rest)
    return m[0] if m else None


# --------------------------------------------------------------------------- #
# rule interface
# --------------------------------------------------------------------------- #

def build(train_normal):
    """Ignore train_normal.  Every table is a literal transcribed from the spec."""
    return {
        "legit_hops": LEGIT_HOPS,
        "toward_udm": TOWARD_UDM,
        "from_udm": FROM_UDM,
        "n10_nfs": N10_NFS,
        "sbi_methods": SBI_METHODS,
        "api_paths": API_PATHS,
        "smf_sdm": SMF_SDM_RESOURCES,
        "smf_uecm": SMF_UECM_RESOURCES,
        "foreign_datasets": FOREIGN_DATASETS,
        "required_body": REQUIRED_BODY_FIELDS,
        "required_query": REQUIRED_QUERY_PARAMS,
    }


def detect(event, ctx):
    if not isinstance(event, dict):
        return False

    iface = event.get("iface")
    if isinstance(iface, str) and iface.strip().upper() != IFACE:
        return False

    src = _nf(event.get("src_nf"))
    dst = _nf(event.get("dst_nf"))
    method = event.get("method")
    method = method.strip().upper() if isinstance(method, str) and method.strip() else None

    # --- C1. HTTP method outside the SBI method set (TS 29.500 table 5.2.7.1-1) ---
    if method is not None and method not in ctx["sbi_methods"]:
        return True

    # --- C2. hop the deployment does not allow (deployment.md) ---
    if src is not None and dst is not None:
        if (src, dst) not in ctx["legit_hops"]:
            return True

    # --- request target ---
    parsed = _split_request_target(event.get("path"))
    if parsed is None:
        return False
    segs, query = parsed
    located = _locate_api(segs)

    hop = (src, dst) if (src is not None and dst is not None) else None
    toward = hop in ctx["toward_udm"] if hop else None
    away = hop in ctx["from_udm"] if hop else None

    # --- C3. producer/consumer role inversion ---
    # Both services on N10 are produced by the UDM; a request addressed to one of
    # their resources may never travel away from the UDM.
    if away and located and located[0] in API_PATHS:
        api, ver, rest = located
        if _is_version(ver) and rest and _match_template(api, rest):
            return True

    # Everything below is about a request travelling towards the UDM.  When the hop
    # cannot be read, or the request is a UDM-originated notification on a callback
    # URI chosen by the SMF, there is nothing here that can be checked.
    if not toward:
        return _user_agent_violation(event, toward, away)

    if located is None:
        return _user_agent_violation(event, toward, away)

    api, ver, rest = located

    # --- C4. a service that is not on this interface ---
    if api == "FOREIGN":
        return True

    # --- C5. malformed {apiName}/{apiVersion} prefix (TS 29.501 clause 4.4.1) ---
    if not _is_version(ver):
        return True

    # --- C6. path not defined in this service's OpenAPI `paths:` ---
    matched = _match_template(api, rest)
    if matched is None:
        return True
    tpl, methods = matched

    # --- C7. method the resource at that path does not define ---
    # OPTIONS is exempt: TS 29.500 clause 6.9 allows it on any target resource.
    if method is not None and method != "OPTIONS" and method not in methods:
        return True

    # --- C8. a resource tree that belongs to a different consumer ---
    allowed = ctx["smf_uecm"] if api == UECM_API else ctx["smf_sdm"]
    if tpl not in allowed:
        return True

    # --- C9. {pduSessionId} that is not a PduSessionId (TS 29.571, integer) ---
    if api == UECM_API and "{pduSessionId}" in tpl:
        value = rest[tpl.index("{pduSessionId}")]
        if not value.isdigit():
            return True

    # --- C10. required query parameter absent ---
    # Only checked when a query string is visible; an absent "?" is absence of
    # evidence, not evidence of absence.
    if query is not None:
        params = _query_params(query)
        for name in ctx["required_query"].get((api, tpl, method), ()):
            if name not in params:
                return True

        # --- C11. GetDataSets asking for another consumer's data set ---
        if (api, tpl, method) == (SDM_API, ("{supi}",), "GET"):
            for raw in params.get("dataset-names", []):
                for name in raw.split(","):
                    if name.strip().upper() in ctx["foreign_datasets"]:
                        return True

    # --- C12. required body field absent ---
    body = _body_obj(event.get("raw_body"))
    if body is not None:
        for field in ctx["required_body"].get((api, tpl, method), ()):
            if field not in body or body[field] is None:
                return True

        # --- C13. SDM subscription monitoring another consumer's resource ---
        if (api, tpl, method) in (
            (SDM_API, ("{ueId}", "sdm-subscriptions"), "POST"),
            (SDM_API, ("{supi}", "sdm-subscriptions"), "POST"),
        ):
            uris = body.get("monitoredResourceUris")
            if isinstance(uris, list):
                for uri in uris:
                    res = _monitored_uri_resource(uri)
                    if res is not None and res not in ctx["smf_sdm"]:
                        return True

    return _user_agent_violation(event, toward, away)


def _user_agent_violation(event, toward, away):
    """TS 29.500 table 5.2.2.1-1: the User-Agent identifies the NF type of the
    NF that originated the request, and the SCP forwards it unchanged."""
    ua = _ua_nf_type(event.get("user_agent"))
    if ua is None:
        return False
    # C14. an NF type that is not party to this reference point
    if ua not in N10_NFS:
        return True
    # C15. the declared originator contradicts the direction of travel
    if toward and ua == "UDM":
        return True
    if away and ua == "SMF":
        return True
    return False


EVIDENCE = """
N10 rule - every condition, and the clause it comes from.

Scope of the interface
  deployment.md, "This interface carries": SMF <-> UDM.
  TS 23.501 clause 4.2.7 (spec/text/23501-k20.txt line 2112):
      "N10: Reference point between the UDM and the SMF."
  operations.md: the Nudm_SDM and Nudm_UECM operations 3GPP defines here.
  spec/openapi/TS29503_Nudm_SDM.yaml   servers: '{apiRoot}/nudm-sdm/v2'
  spec/openapi/TS29503_Nudm_UECM.yaml  servers: '{apiRoot}/nudm-uecm/v1'

  Note on operations.md: its table omits Nudm_SDM Subscribe/Unsubscribe, but
  TS 23.502 clause 4.3.2.2.1 step 4 ("subscribes to be notified when this
  subscription data is modified using Nudm_SDM_Subscribe", line 3023) and
  clause 4.3.4.2 step 14 (line 3651) show the SMF issues them on this interface.
  They are therefore treated as legitimate, not as violations.

C1  HTTP method outside the SBI method set.
    TS 29.500 table 5.2.7.1-1 (spec/text/29500-j70.txt lines 1633-1635) enumerates
    the HTTP methods supported on SBI: DELETE, GET, PATCH, POST, PUT, OPTIONS.
    Anything else (HEAD, TRACE, CONNECT, ...) is not an SBI method.
    Checked only when `method` is present.

C2  A hop the deployment does not allow.
    deployment.md, "Communication model": "Every request on this interface is
    relayed by the SCP, so exactly one end of a hop is the SCP. The legitimate hops
    are therefore SMF -> SCP, SCP -> SMF, UDM -> SCP, SCP -> UDM (plus SCP -> SCP)."
    Any other ordered pair of recognised NF types fires - this covers an NF that is
    not party to N10 appearing on either end (AMF, UDR, NEF, ...), and a direct
    SMF -> UDM hop that bypasses the SCP.
    NF names are resolved against the NFType enumeration of TS 29.510
    table 6.1.6.3.3-1; an unrecognised name is never a violation.

C3  Producer/consumer role inversion.
    Both services carried here are produced by the UDM: TS29503_Nudm_SDM.yaml and
    TS29503_Nudm_UECM.yaml define `servers:` at the UDM and the SMF only as the
    consumer (operations.md, column "NF쌍": all five operations are SMF->UDM).
    A request that addresses a resource defined under those `paths:` while
    travelling away from the UDM (UDM -> SCP, SCP -> SMF) inverts those roles.
    Deliberately narrow: it fires only when the target actually matches an
    Nudm_SDM/Nudm_UECM path template, so a UDM notification delivered to a
    callback URI the SMF chose itself is untouched.

C4  A service that is not on this interface.
    Only nudm-sdm and nudm-uecm are defined here (the two files under
    spec/openapi/, per operations.md "이 인터페이스 서비스의 OpenAPI 정의").
    A request towards the UDM whose {apiName} segment is some other 3GPP service
    API (nudm-ueau, nudr-dr, nnrf-disc, namf-comm, ...) is not this interface's.

C5  Malformed {apiName}/{apiVersion} prefix.
    TS 29.501 clause 4.4.1, referenced from the `servers:` block of both OpenAPI
    files ("apiRoot as defined in clause 4.4 of 3GPP TS 29.501") and from
    TS 29.500 line 1740 (RESOURCE_URI_STRUCTURE_NOT_FOUND): the resource URI is
    {apiRoot}/{apiName}/{apiVersion}/{apiSpecificResourceUriPart}.  The segment
    after the API name must be a version segment.  The version *number* is never
    compared - nudm-sdm is served at v2 and nudm-uecm at v1, and a number is not
    a condition this rule may carry.

C6  A path that is not defined in this service's OpenAPI `paths:`.
    The full `paths:` list of both files is transcribed into SDM_PATHS and
    UECM_PATHS.  A request towards the UDM whose resource part matches no template
    - wrong segment count, an unknown literal segment, a traversal artefact, a
    misspelling - is a path the producer does not expose.

C7  A method the resource at that path does not define.
    The method set of each template is exactly the methods listed under that path
    in the OpenAPI file.  Examples: /{supi}/sm-data defines get only
    (TS29503_Nudm_SDM.yaml line 773); /{ueId}/registrations/smf-registrations
    defines get only (TS29503_Nudm_UECM.yaml line 1026);
    /{ueId}/registrations/smf-registrations/{pduSessionId} defines put, delete,
    get, patch (lines 1081, 1327, 1401, 1446).
    OPTIONS is exempt - TS 29.500 clause 6.9 (line 2652) allows it on any target
    resource to discover communication options.

C8  A resource tree that belongs to a different consumer.
    operations.md names the SMF's operations on this interface.
    Nudm_UECM, allowed: /{ueId}/registrations/smf-registrations and
    /{ueId}/registrations/smf-registrations/{pduSessionId}.  Everything else in
    that API is another consumer's tree - amf-3gpp-access / amf-non-3gpp-access
    and their dereg-amf, pei-update, roaming-info-update sub-resources (AMF),
    smsf-3gpp-access / smsf-non-3gpp-access (SMSF), ip-sm-gw (IP-SM-GW),
    nwdaf-registrations (NWDAF), send-routing-info-sm (SMS-GMSC), location (GMLC),
    trigger-auth (AMF), restore-pcscf (the SMF *receives* P-CSCF restoration via
    the pcscfRestorationCallbackUri it supplies in SmfRegistration,
    TS29503_Nudm_UECM.yaml line 2960, it does not trigger it), and the
    /{ueId}/registrations collection.
    Nudm_SDM, allowed: /{supi} (GetDataSets, but see C11), /{supi}/sm-data
    (operations.md GetSmData; TS 23.502 clause 4.3.2.2.1 step 4),
    /{ueId}/sdm-subscriptions and /{ueId}/sdm-subscriptions/{subscriptionId}
    (TS 23.502 lines 3023 and 3651), /{supi}/trace-data (TS 23.501 line 7829:
    "Trace Requirements ... delivered together with other subscription data by the
    UDM towards the AMF, the SMF and/or the SMSF"), /{supi}/nssai (TS 23.502 line
    5041: the SMF+PGW-C retrieves the Subscribed S-NSSAI via Nudm_SDM_Get),
    /{supi}/5mbs-data, and the shared-data resources.  Everything else is another
    consumer's: am-data and its sor-ack / upu-ack / subscribed-snssais-ack /
    cag-ack / update-sor / ecr-data sub-resources, smf-select-data,
    ue-context-in-amf-data, ue-context-in-smf-data, ue-context-in-smsf-data
    (TS 23.502 line 1739 - the AMF retrieves these), sms-data, sms-mng-data,
    the lcs-* resources, v2x-data, prose-data, a2x-data, uc-data, time-sync-data,
    ranging-slpos-data, rangingsl-privacy-data, id-translation-result,
    group-data/group-identifiers and multiple-identifiers.

C9  {pduSessionId} that is not a PDU session identifier.
    TS29503_Nudm_UECM.yaml, /{ueId}/registrations/smf-registrations/{pduSessionId},
    parameter pduSessionId: schema $ref TS29571_CommonData.yaml PduSessionId,
    which is an integer.  A non-numeric value in that segment is not a
    PduSessionId.  No bound is applied - a bound would be a number.

C10 A required query parameter that is absent.
    TS29503_Nudm_SDM.yaml /{supi} get, parameter dataset-names: `required: true`
    (line 51).  TS29503_Nudm_UECM.yaml /{ueId}/registrations get, parameter
    registration-dataset-names: `required: true` (line 42).
    Checked only when the request target carries a query string at all; a path
    recorded without "?" is absence of evidence.

C11 GetDataSets asking for another consumer's data set.
    TS29503_Nudm_SDM.yaml components.schemas.DataSetName (line 5866) enumerates the
    data set names; each maps to the resource of the same name.  A request towards
    the UDM naming AM, SMF_SEL, UEC_SMF, UEC_SMSF, UEC_AMF, SMS_SUB, SMS_MNG,
    LCS_PRIVACY, LCS_MO, LCS_SUB, LCS_BCA, V2X, PROSE, UC, A2X or
    RANGINGSL_PRIVACY reaches the same data C8 forbids reaching directly.
    SM, TRACE and MBS are allowed, and because DataSetName is an `anyOf` with a
    free-string branch for forward compatibility, an unrecognised value is never a
    violation.

C12 A required body field that is absent.
    TS29503_Nudm_UECM.yaml components.schemas.SmfRegistration (line 2935)
    `required: smfInstanceId, pduSessionId, singleNssai, plmnId`, requestBody
    `required: true` for PUT on smf-registrations/{pduSessionId}.
    components.schemas.SmfRegistrationModification (line 3321)
    `required: smfInstanceId` for PATCH on the same resource.
    TS29503_Nudm_SDM.yaml components.schemas.SdmSubscription (line 4298)
    `required: nfInstanceId, callbackReference, monitoredResourceUris`,
    requestBody `required: true` for POST on sdm-subscriptions.
    Checked only when raw_body is present and parses as a JSON object; data/schema.md
    says raw_body is usually null, and a body that cannot be seen is not evidence.

C13 An SDM subscription that monitors another consumer's resource.
    SdmSubscription.monitoredResourceUris (TS29503_Nudm_SDM.yaml line 4298) names
    the resources whose changes will be notified.  A monitored URI that resolves to
    an Nudm_SDM resource outside the SMF's set (C8) obtains, by notification, the
    data C8 forbids reading.  URIs that do not resolve to an Nudm_SDM path template
    are ignored.

C14 A User-Agent naming an NF type that is not party to this reference point.
    TS 29.500 table 5.2.2.1-1 (spec/text/29500-j70.txt lines 508-513):
    "This header shall be mainly used to identify the NF type of the HTTP/2 client",
    and for indirect communication a request "forwarded by the SCP ... shall
    identify the NF type of the original NF that issued the request (i.e. the SCP
    shall forward the header received in the incoming request)".  The content
    "should start with the value of NF type ... or 'SCP'".  On N10 the only NFs that
    can originate a request are the SMF and the UDM (deployment.md), plus the SCP.
    A leading token that is some other NFType value of TS 29.510 table 6.1.6.3.3-1
    (AMF, NEF, UDR, NWDAF, ...) names an originator this interface cannot have.
    A User-Agent whose leading token is not a recognised NFType (a product string
    such as "Open5GS-SMFd/2.7.0", "curl/8.4.0") is never a violation - the pattern
    is a "should".

C15 A User-Agent that contradicts the direction of travel.
    Same clause.  On a hop towards the UDM (SMF -> SCP, SCP -> UDM) the originator
    is the SMF, so a forwarded User-Agent of "UDM" is impossible; on a hop away from
    the UDM (UDM -> SCP, SCP -> SMF) the originator is the UDM, so "SMF" is
    impossible.  "SCP" is accepted in both directions.

What this rule deliberately does not do
  No window, interval, count, rate, ratio or timeout; no numeric literal is compared
  against anything except the digit-ness of a path segment (C9) and the digit-ness
  of a version segment (C5).  No state is carried between events: detect() reads the
  one event handed to it and the tables build() returned, and build() ignores
  train_normal entirely.  Fields that data/schema.md says are not observed - status
  codes, response bodies, HTTP headers including 3gpp-Sbi-*, addresses, ports - are
  never referenced.  When a field needed by a condition is missing or unreadable the
  condition is skipped rather than fired.
"""
