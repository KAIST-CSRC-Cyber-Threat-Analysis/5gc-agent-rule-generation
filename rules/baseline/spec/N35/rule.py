# N35(UDM<->UDR) 구간에서 규격상 존재할 수 없는 SBI 요청을 단건으로 판정하는 침입탐지 규칙
"""
N35 (UDM <-> UDR, Nudr_DataRepository) stateless invariant rule.

Every table below is derived from the specification shipped in this workspace
(spec/openapi/TS29504_Nudr_DR.yaml, spec/openapi/TS29505_Subscription_Data.yaml,
spec/text/23501, spec/text/23502, spec/text/29500) and from deployment.md.
`build(train_normal)` ignores its argument entirely; nothing is measured, nothing
is remembered between events.
"""

import json
import re
from urllib.parse import unquote

IFACE = "N35"


# ---------------------------------------------------------------------------
# 1. Legitimate hops - deployment.md, "Communication model"
# ---------------------------------------------------------------------------
_ALLOWED_HOPS = frozenset(
    [
        ("UDM", "SCP"),
        ("SCP", "UDM"),
        ("UDR", "SCP"),
        ("SCP", "UDR"),
        ("SCP", "SCP"),
    ]
)

# deployment.md "Network functions deployed", minus the three NFs that may
# appear on this interface (UDM, UDR and the relaying SCP).
_FOREIGN_NF_TOKENS = frozenset(["AMF", "AUSF", "BSF", "NRF", "NSSF", "PCF", "SMF"])


# ---------------------------------------------------------------------------
# 2. SBI API names.  TS 29.504 `servers.url: '{apiRoot}/nudr-dr/v2'` - the only
#    API root the UDR produces on N35 is nudr-dr.  TS 23.501 clause 4.2.5 /
#    Table 5.2.12.1-1 of TS 23.502: UDM consumes, UDR produces.
# ---------------------------------------------------------------------------
_UDR_APIS = frozenset(["nudr-dr", "nudr-group-id-map"])

_UDM_APIS = frozenset(
    [
        "nudm-sdm",
        "nudm-uecm",
        "nudm-ueau",
        "nudm-ee",
        "nudm-pp",
        "nudm-niddau",
        "nudm-mt",
        "nudm-ssau",
        "nudm-rsds",
    ]
)

# API roots produced by NFs that are not an endpoint of N35 at all.
_OTHER_APIS = frozenset(
    [
        "namf-comm", "namf-evts", "namf-mt", "namf-loc",
        "nsmf-pdusession", "nsmf-event-exposure",
        "nausf-auth", "nausf-sorprotection", "nausf-upuprotection",
        "npcf-am-policy-control", "npcf-smpolicycontrol",
        "npcf-policyauthorization", "npcf-bdtpolicycontrol",
        "npcf-ue-policy-control", "npcf-eventexposure",
        "nnrf-nfm", "nnrf-disc", "nnrf-oauth2",
        "nnssf-nsselection", "nnssf-nssaiavailability",
        "nbsf-management",
        "nnef-pfdmanagement", "nnef-eventexposure", "nnef-smcontext",
        "nchf-convergedcharging", "nchf-spendinglimitcontrol",
        "nsmsf-sms", "nnwdaf-eventssubscription", "nnwdaf-analyticsinfo",
        "n5g-eir-eic", "nudsf-dr", "nlmf-loc", "ngmlc-loc",
    ]
)


# ---------------------------------------------------------------------------
# 3. Nudr_DataRepository data sets - TS 29.504 `paths:` roots.
#    TS 23.501 clause 4.2.5: "the 5G System architecture allows the UDM, PCF,
#    NEF and ADM to store data in the UDR, including subscription data and
#    policy data by UDM and PCF, structured data for exposure and application
#    data ... by the NEF, Ambient IoT data by ADM."
#    operations.md: every N35 operation is under subscription-data.
# ---------------------------------------------------------------------------
_UDM_DATA_SET = "subscription-data"

_OTHER_DATA_SETS = frozenset(
    ["policy-data", "application-data", "exposure-data", "aiot-data"]
)

# TS 29.504 `/data-restoration-events` post:
#   "# This is a pseudo operation, clients shall NOT invoke this method!"
_PSEUDO_RESOURCE = "data-restoration-events"


# ---------------------------------------------------------------------------
# 4. subscription-data resource tree: path template -> method -> required query
#    parameters.  Generated verbatim from TS29505_Subscription_Data.yaml
#    (`paths:` keys, the method keys under each, and every parameter with
#    `in: query` + `required: true`).
# ---------------------------------------------------------------------------
_PATHS = [
    ('/subscription-data/group-data/5g-vn-groups', {"GET": []}),
    ('/subscription-data/group-data/5g-vn-groups/internal', {"GET": ["internal-group-ids"]}),
    ('/subscription-data/group-data/5g-vn-groups/pp-profile-data', {"GET": []}),
    ('/subscription-data/group-data/5g-vn-groups/{externalGroupId}', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/group-data/group-identifiers', {"GET": []}),
    ('/subscription-data/group-data/mbs-group-membership', {"GET": []}),
    ('/subscription-data/group-data/mbs-group-membership/internal', {"GET": ["internal-group-ids"]}),
    ('/subscription-data/group-data/mbs-group-membership/pp-profile-data', {"GET": []}),
    ('/subscription-data/group-data/mbs-group-membership/{externalGroupId}', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/group-data/{ueGroupId}/ee-profile-data', {"GET": []}),
    ('/subscription-data/group-data/{ueGroupId}/ee-subscriptions', {"GET": [], "POST": []}),
    ('/subscription-data/group-data/{ueGroupId}/ee-subscriptions/{subsId}', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/group-data/{ueGroupId}/ee-subscriptions/{subsId}/amf-subscriptions', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/group-data/{ueGroupId}/ee-subscriptions/{subsId}/hss-subscriptions', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/group-data/{ueGroupId}/ee-subscriptions/{subsId}/smf-subscriptions', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/shared-data', {"GET": ["shared-data-ids"]}),
    ('/subscription-data/shared-data/{sharedDataId}', {"GET": []}),
    ('/subscription-data/subs-to-notify', {"DELETE": ["ue-id"], "GET": ["ue-id"], "POST": []}),
    ('/subscription-data/subs-to-notify/{subsId}', {"DELETE": [], "GET": [], "PATCH": []}),
    ('/subscription-data/{ueId}', {"GET": []}),
    ('/subscription-data/{ueId}/5mbs-data', {"GET": []}),
    ('/subscription-data/{ueId}/a2x-data', {"GET": []}),
    ('/subscription-data/{ueId}/authentication-data/authentication-status', {"DELETE": [], "GET": [], "PUT": []}),
    ('/subscription-data/{ueId}/authentication-data/authentication-status/{servingNetworkName}', {"DELETE": [], "GET": [], "PUT": []}),
    ('/subscription-data/{ueId}/authentication-data/authentication-subscription', {"GET": [], "PATCH": []}),
    ('/subscription-data/{ueId}/context-data', {"GET": ["context-dataset-names"]}),
    ('/subscription-data/{ueId}/context-data/amf-3gpp-access', {"GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/amf-non-3gpp-access', {"GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/ee-subscriptions', {"GET": [], "POST": []}),
    ('/subscription-data/{ueId}/context-data/ee-subscriptions/{subsId}', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/ee-subscriptions/{subsId}/amf-subscriptions', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/ee-subscriptions/{subsId}/hss-subscriptions', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/ee-subscriptions/{subsId}/smf-subscriptions', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/ip-sm-gw', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/location', {"GET": []}),
    ('/subscription-data/{ueId}/context-data/mwd', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/nidd-authorizations', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/pei-info', {"GET": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/roaming-information', {"GET": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/sdm-subscriptions', {"GET": [], "POST": []}),
    ('/subscription-data/{ueId}/context-data/sdm-subscriptions/{subsId}', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/sdm-subscriptions/{subsId}/hss-sdm-subscriptions', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/service-specific-authorizations/{serviceType}', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/smf-registrations', {"GET": []}),
    ('/subscription-data/{ueId}/context-data/smf-registrations/{pduSessionId}', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/smsf-3gpp-access', {"DELETE": [], "GET": [], "PUT": []}),
    ('/subscription-data/{ueId}/context-data/smsf-non-3gpp-access', {"DELETE": [], "GET": [], "PUT": []}),
    ('/subscription-data/{ueId}/coverage-restriction-data', {"GET": []}),
    ('/subscription-data/{ueId}/ee-profile-data', {"GET": []}),
    ('/subscription-data/{ueId}/identity-data', {"GET": [], "PATCH": []}),
    ('/subscription-data/{ueId}/lcs-mo-data', {"GET": []}),
    ('/subscription-data/{ueId}/lcs-privacy-data', {"GET": []}),
    ('/subscription-data/{ueId}/lcs-subscription-data', {"GET": []}),
    ('/subscription-data/{ueId}/nidd-authorization-data', {"GET": ["single-nssai", "dnn", "mtc-provider-information"]}),
    ('/subscription-data/{ueId}/operator-determined-barring-data', {"GET": []}),
    ('/subscription-data/{ueId}/operator-specific-data', {"DELETE": [], "GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/pp-data', {"GET": [], "PATCH": []}),
    ('/subscription-data/{ueId}/pp-data-store', {"GET": []}),
    ('/subscription-data/{ueId}/pp-data-store/{afInstanceId}', {"DELETE": [], "GET": [], "PUT": []}),
    ('/subscription-data/{ueId}/pp-profile-data', {"GET": []}),
    ('/subscription-data/{ueId}/prose-data', {"GET": []}),
    ('/subscription-data/{ueId}/ranging-slpos-data', {"GET": []}),
    ('/subscription-data/{ueId}/rangingsl-privacy-data', {"GET": []}),
    ('/subscription-data/{ueId}/service-specific-authorization-data/{serviceType}', {"GET": ["single-nssai", "dnn"]}),
    ('/subscription-data/{ueId}/time-sync-data', {"GET": []}),
    ('/subscription-data/{ueId}/uc-data', {"GET": []}),
    ('/subscription-data/{ueId}/ue-update-confirmation-data', {"GET": []}),
    ('/subscription-data/{ueId}/ue-update-confirmation-data/sor-data', {"GET": [], "PATCH": [], "PUT": []}),
    ('/subscription-data/{ueId}/ue-update-confirmation-data/subscribed-cag', {"GET": [], "PUT": []}),
    ('/subscription-data/{ueId}/ue-update-confirmation-data/subscribed-snssais', {"GET": [], "PUT": []}),
    ('/subscription-data/{ueId}/ue-update-confirmation-data/upu-data', {"GET": [], "PUT": []}),
    ('/subscription-data/{ueId}/v2x-data', {"GET": []}),
    ('/subscription-data/{ueId}/{servingPlmnId}/provisioned-data', {"GET": []}),
    ('/subscription-data/{ueId}/{servingPlmnId}/provisioned-data/am-data', {"GET": []}),
    ('/subscription-data/{ueId}/{servingPlmnId}/provisioned-data/lcs-bca-data', {"GET": []}),
    ('/subscription-data/{ueId}/{servingPlmnId}/provisioned-data/sm-data', {"GET": []}),
    ('/subscription-data/{ueId}/{servingPlmnId}/provisioned-data/smf-selection-subscription-data', {"GET": []}),
    ('/subscription-data/{ueId}/{servingPlmnId}/provisioned-data/sms-data', {"GET": []}),
    ('/subscription-data/{ueId}/{servingPlmnId}/provisioned-data/sms-mng-data', {"GET": []}),
    ('/subscription-data/{ueId}/{servingPlmnId}/provisioned-data/trace-data', {"GET": []}),
]

# Request bodies whose schema is defined inside TS29505_Subscription_Data.yaml
# itself and carries a top-level `required:` list, for the plain-object cases.
_REQUIRED_BODY = {
    # SorData / UpuData / NssaiAckData / CagAckData
    ('/subscription-data/{ueId}/ue-update-confirmation-data/sor-data', 'PUT'):
        ("provisioningTime", "ueUpdateStatus"),
    ('/subscription-data/{ueId}/ue-update-confirmation-data/upu-data', 'PUT'):
        ("provisioningTime", "ueUpdateStatus"),
    ('/subscription-data/{ueId}/ue-update-confirmation-data/subscribed-snssais', 'PUT'):
        ("provisioningTime", "ueUpdateStatus"),
    ('/subscription-data/{ueId}/ue-update-confirmation-data/subscribed-cag', 'PUT'):
        ("provisioningTime", "ueUpdateStatus"),
    # SubscriptionDataSubscriptions
    ('/subscription-data/subs-to-notify', 'POST'):
        ("monitoredResourceUris", "callbackReference"),
    # SmfSubscriptionInfo / HssSubscriptionInfo
    ('/subscription-data/{ueId}/context-data/ee-subscriptions/{subsId}/smf-subscriptions', 'PUT'):
        ("smfSubscriptionList",),
    ('/subscription-data/group-data/{ueGroupId}/ee-subscriptions/{subsId}/smf-subscriptions', 'PUT'):
        ("smfSubscriptionList",),
    ('/subscription-data/{ueId}/context-data/ee-subscriptions/{subsId}/hss-subscriptions', 'PUT'):
        ("hssSubscriptionList",),
    ('/subscription-data/group-data/{ueGroupId}/ee-subscriptions/{subsId}/hss-subscriptions', 'PUT'):
        ("hssSubscriptionList",),
    ('/subscription-data/{ueId}/context-data/sdm-subscriptions/{subsId}/hss-sdm-subscriptions', 'PUT'):
        ("hssSubscriptionList",),
    # NiddAuthorizationInfo / ServiceSpecificAuthorizationInfo
    ('/subscription-data/{ueId}/context-data/nidd-authorizations', 'PUT'):
        ("niddAuthorizationList",),
    ('/subscription-data/{ueId}/context-data/service-specific-authorizations/{serviceType}', 'PUT'):
        ("serviceSpecificAuthorizationList",),
}

# TS 29.500 clause 6.9 / clause 9.3.7 of IETF RFC 9110: OPTIONS may be sent by
# any consumer against any resource, and HEAD is the bodyless form of GET.
# Neither is enumerated in the OpenAPI method lists, so neither is judged here.
_JUDGED_METHODS = frozenset(["GET", "PUT", "POST", "PATCH", "DELETE"])

_BAD_SEGMENTS = frozenset(["", ".", ".."])

_NF_TOKEN_RE = re.compile(r"[A-Za-z0-9]+")


def build(train_normal):
    """Ignore train_normal.  Everything comes from the specification."""
    templates = []
    for tmpl, methods in _PATHS:
        segs = tuple(tmpl.strip("/").split("/"))
        literals = tuple(
            None if s.startswith("{") and s.endswith("}") else s for s in segs
        )
        specificity = sum(1 for s in literals if s is not None)
        templates.append((tmpl, literals, specificity, methods))

    by_len = {}
    for entry in templates:
        by_len.setdefault(len(entry[1]), []).append(entry)

    return {
        "templates_by_len": by_len,
        "allowed_hops": _ALLOWED_HOPS,
        "foreign_nf_tokens": _FOREIGN_NF_TOKENS,
        "udr_apis": _UDR_APIS,
        "udm_apis": _UDM_APIS,
        "other_apis": _OTHER_APIS,
        "other_data_sets": _OTHER_DATA_SETS,
        "required_body": _REQUIRED_BODY,
    }


# ---------------------------------------------------------------------------
# helpers (pure functions of the single event in hand)
# ---------------------------------------------------------------------------

def _split_path(path):
    """Return (segments, query_names) for a request path."""
    raw = path.split("#", 1)[0]
    if "?" in raw:
        raw, query = raw.split("?", 1)
    else:
        query = ""
    segs = raw.split("/")
    if segs and segs[0] == "":
        segs = segs[1:]
    if len(segs) > 1 and segs[-1] == "":          # tolerate one trailing slash
        segs = segs[:-1]
    names = set()
    for part in query.split("&"):
        if not part:
            continue
        name = part.split("=", 1)[0]
        if name:
            names.add(unquote(name))
    return segs, names


def _match(ctx, segs):
    """Most-specific matching TS 29.505 path templates for a resource path."""
    cands = ctx["templates_by_len"].get(len(segs))
    if not cands:
        return []
    hits = []
    for tmpl, literals, specificity, methods in cands:
        for got, want in zip(segs, literals):
            if want is not None and got != want:
                break
        else:
            hits.append((specificity, tmpl, methods))
    if not hits:
        return []
    best = max(h[0] for h in hits)
    return [(t, m) for s, t, m in hits if s == best]


def _json_body(raw_body):
    if not isinstance(raw_body, str):
        return None, False
    text = raw_body.strip()
    if not text:
        return None, False
    try:
        return json.loads(text), True
    except (ValueError, TypeError):
        return None, False


def detect(event, ctx):
    if not isinstance(event, dict):
        return False

    iface = event.get("iface")
    if isinstance(iface, str) and iface.strip().upper() != IFACE:
        return False

    src = event.get("src_nf")
    dst = event.get("dst_nf")
    src_u = src.strip().upper() if isinstance(src, str) and src.strip() else None
    dst_u = dst.strip().upper() if isinstance(dst, str) and dst.strip() else None

    # --- C1: hop not permitted by deployment.md -----------------------------
    if src_u and dst_u and (src_u, dst_u) not in ctx["allowed_hops"]:
        return True

    toward_udr = (src_u, dst_u) in (("UDM", "SCP"), ("SCP", "UDR"))
    toward_udm = (src_u, dst_u) in (("UDR", "SCP"), ("SCP", "UDM"))

    # --- C2: self-declared NF type that cannot be on this interface ---------
    ua = event.get("user_agent")
    if isinstance(ua, str):
        for token in _NF_TOKEN_RE.findall(ua):
            if token.upper() in ctx["foreign_nf_tokens"]:
                return True

    path = event.get("path")
    if not isinstance(path, str) or not path:
        return False
    segs, query_names = _split_path(path)
    if not segs:
        return False

    method = event.get("method")
    method_u = method.strip().upper() if isinstance(method, str) and method.strip() else None

    # --- C3: an API root produced by neither UDM nor UDR --------------------
    seg_set = set(segs)
    if seg_set & ctx["other_apis"]:
        return True

    # --- C4: producer/consumer roles inverted -------------------------------
    if toward_udr and (seg_set & ctx["udm_apis"]):
        return True
    if toward_udm and (seg_set & ctx["udr_apis"]):
        return True

    # Everything below judges a request addressed to the Nudr_DataRepository
    # service.  If the request is not one, there is nothing here to check.
    if "nudr-dr" not in segs:
        return False
    idx = segs.index("nudr-dr")
    rest = segs[idx + 2:]          # skip the apiName and the apiVersion segment
    if not rest:
        return False

    # --- C5: a data set that is not the UDM's -------------------------------
    if rest[0] == _PSEUDO_RESOURCE:
        return True
    if rest[0] in ctx["other_data_sets"]:
        return True
    if rest[0] != _UDM_DATA_SET:
        return True

    # --- C6: dot or empty path segment --------------------------------------
    for seg in rest:
        if seg in _BAD_SEGMENTS or unquote(seg) in _BAD_SEGMENTS:
            return True

    # --- C7: resource not defined in TS 29.505 ------------------------------
    matches = _match(ctx, rest)
    if not matches:
        return True

    if method_u is None or method_u not in _JUDGED_METHODS:
        return False

    # --- C8: method not defined on that resource ----------------------------
    if all(method_u not in methods for _, methods in matches):
        return True

    # --- C9: a `required: true` query parameter is absent -------------------
    satisfied = False
    for _, methods in matches:
        required = methods.get(method_u)
        if required is None:
            continue
        if all(name in query_names for name in required):
            satisfied = True
            break
    if not satisfied:
        return True

    # --- body-derived conditions: only when the body is actually observable -
    body, ok = _json_body(event.get("raw_body"))
    if not ok:
        return False

    # --- C10: PATCH body is not a JSON Patch document -----------------------
    if method_u == "PATCH":
        if not isinstance(body, list):
            return True
        for item in body:
            if not isinstance(item, dict):
                return True
            if "op" not in item or "path" not in item:
                return True
        return False

    # --- C11: a required body property is absent ----------------------------
    if method_u in ("PUT", "POST") and isinstance(body, dict):
        for tmpl, _ in matches:
            required = ctx["required_body"].get((tmpl, method_u))
            if required and any(name not in body for name in required):
                return True

    return False


EVIDENCE = """
N35 = UDM <-> UDR (TS 23.501 clause 4.2.7, "N35: Reference point between UDM and
UDR").  The service carried is Nudr_DataRepository, defined by
spec/openapi/TS29504_Nudr_DR.yaml, whose subscription-data resources are defined
by spec/openapi/TS29505_Subscription_Data.yaml.

Every condition below is decided from the single request in hand.  There is no
window, no counter, no rate and no threshold anywhere in the rule, and `ctx`
holds only tables transcribed from the specification.  `build()` never looks at
its argument.  When a field needed by a condition is missing or None, detect()
returns False.

--------------------------------------------------------------------------------
C1  Hop not permitted by the deployment
--------------------------------------------------------------------------------
Source: deployment.md, "Communication model": "Every request on this interface is
relayed by the SCP, so exactly one end of a hop is the SCP.  The legitimate hops
are therefore `UDM -> SCP` . `SCP -> UDM` . `UDR -> SCP` . `SCP -> UDR` (plus
`SCP -> SCP` ...)".

Fires when (src_nf, dst_nf) is not one of those five ordered pairs - e.g. a
direct UDM -> UDR hop (no SCP end), or any hop naming an NF that is not an
endpoint of this interface (AMF -> UDR, SMF -> SCP, ...).  Skipped when either
endpoint is absent.

--------------------------------------------------------------------------------
C2  Self-declared NF type that cannot appear on this interface
--------------------------------------------------------------------------------
Source: deployment.md table - "Network functions deployed: AMF, AUSF, BSF, NRF,
NSSF, PCF, SCP, SMF, UDM, UDR" and "This interface carries UDM <-> UDR"; the SCP
is the only third party, per the Communication model paragraph.
Source: TS 29.500 clause 5.2.2.2, the User-Agent header carries the NF type of
the HTTP client.

Fires when the consumer-written `user_agent` contains, as a whole alphanumeric
token, the name of a deployed NF that is neither UDM, UDR nor SCP - i.e. one of
AMF, AUSF, BSF, NRF, NSSF, PCF, SMF.  Matching is by token, so vendor strings
such as "Open5GS-UDM/2.7.2" (tokens OPEN5GS, UDM, 2, 7, 2) are untouched.  The
field is unverified by design (data/schema.md), so this condition asserts only
that no legitimate party on N35 identifies itself as one of those NFs.

--------------------------------------------------------------------------------
C3  An SBI API root produced by neither UDM nor UDR
--------------------------------------------------------------------------------
Source: TS 29.504 `servers: url: '{apiRoot}/nudr-dr/v2'` - the resource URI of an
SBI request begins with the apiName of the producing NF.  deployment.md: this
interface carries UDM <-> UDR only.

Fires when a path segment is the apiName of a service produced by some other NF
(namf-comm, namf-evts, namf-mt, namf-loc, nsmf-pdusession, nsmf-event-exposure,
nausf-auth, nausf-sorprotection, nausf-upuprotection, npcf-am-policy-control,
npcf-smpolicycontrol, npcf-policyauthorization, npcf-bdtpolicycontrol,
npcf-ue-policy-control, npcf-eventexposure, nnrf-nfm, nnrf-disc, nnrf-oauth2,
nnssf-nsselection, nnssf-nssaiavailability, nbsf-management, nnef-pfdmanagement,
nnef-eventexposure, nnef-smcontext, nchf-convergedcharging,
nchf-spendinglimitcontrol, nsmsf-sms, nnwdaf-eventssubscription,
nnwdaf-analyticsinfo, n5g-eir-eic, nudsf-dr, nlmf-loc, ngmlc-loc).  Neither
endpoint of N35 produces any of these, in either direction.  The query string is
stripped before segments are examined.

--------------------------------------------------------------------------------
C4  Producer and consumer roles inverted
--------------------------------------------------------------------------------
Source: operations.md - on N35 the UDM is the NF service consumer of
Nudr_DataRepository and the UDR is its producer; only the Notify /
DataRestorationNotification callbacks run UDR -> UDM.  TS 23.502
Table 5.2.12.1-1 ("NF services provided by UDR ... Example Consumer(s) UDM, PCF,
NEF, ADM").

Fires when a request travelling toward the UDR (hop UDM -> SCP or SCP -> UDR)
addresses a UDM-produced API root (nudm-sdm, nudm-uecm, nudm-ueau, nudm-ee,
nudm-pp, nudm-niddau, nudm-mt, nudm-ssau, nudm-rsds) - the UDR produces no Nudm
service; or when a request travelling toward the UDM (hop UDR -> SCP or
SCP -> UDM) addresses a UDR-produced API root (nudr-dr, nudr-group-id-map) - the
UDM produces no Nudr service, so the UDR cannot be consuming one from it.

--------------------------------------------------------------------------------
C5  A UDR data set that is not the UDM's
--------------------------------------------------------------------------------
Source: TS 23.501 clause 4.2.5 - "the 5G System architecture allows the UDM, PCF,
NEF and ADM to store data in the UDR, including subscription data and policy data
by UDM and PCF, structured data for exposure and application data (including
Packet Flow Descriptions ... AF request information for multiple UEs) by the NEF,
Ambient IoT data by ADM."
Source: TS 29.504 `paths:` - the resource tree under nudr-dr is rooted at
subscription-data, policy-data, application-data, exposure-data, aiot-data and
data-restoration-events.
Source: operations.md - every N35 operation listed is under subscription-data.

Fires when the first resource segment after `{apiRoot}/nudr-dr/<apiVersion>` is
not `subscription-data`: `policy-data` (PCF's data set), `application-data`
(NEF/AF's), `exposure-data` (NEF's), `aiot-data` (ADM's), or anything else.

It also fires on `data-restoration-events`, which TS 29.504 marks in the POST
operation itself: "# This is a pseudo operation, clients shall NOT invoke this
method!"  (The corresponding real traffic is the restorationNotification callback
to `{dataRestorationCallbackUri}`, which is not this resource.)

--------------------------------------------------------------------------------
C6  Dot or empty path segment
--------------------------------------------------------------------------------
Source: TS 29.500 clause 5.2.7.2, RESOURCE_URI_STRUCTURE_NOT_FOUND (clause
5.2.7.1 table): "a path segment of an 'apiSpecificResourceUriPart' ... neither
matches the format of an expected known variable part nor matches the name of an
expected fixed part".  IETF RFC 3986 clause 5.2.4 removes "." and ".." during
reference resolution, so neither can be a variable part such as {ueId}.

Fires when any segment of the resource path is empty, "." or "..", raw or
percent-encoded.  One trailing slash is tolerated before the check.

--------------------------------------------------------------------------------
C7  A subscription-data resource TS 29.505 does not define
--------------------------------------------------------------------------------
Source: the 80 keys of `paths:` in TS29505_Subscription_Data.yaml (a superset of
the subscription-data paths $ref'd from TS29504_Nudr_DR.yaml - the diff is only
/subscription-data/{ueId}, /subscription-data/{ueId}/pp-data-store/{afInstanceId}
and /subscription-data/{ueId}/ue-update-confirmation-data, all of which are
accepted here).
Source: TS 29.500 clause 5.2.7.2 - "If the specified target resource does not
exist, the NF shall reject the HTTP method with ... 404 Not Found".

Fires when the resource path matches no path template: the segment count must
equal a template's, every fixed segment must match by name, and template
placeholders ({ueId}, {servingPlmnId}, {subsId}, {pduSessionId},
{externalGroupId}, {ueGroupId}, {sharedDataId}, {serviceType}, {afInstanceId},
{servingNetworkName}) match one segment each.

--------------------------------------------------------------------------------
C8  A method the resource does not define
--------------------------------------------------------------------------------
Source: the method keys under each `paths:` entry of
TS29505_Subscription_Data.yaml, transcribed into the table `_PATHS`.  Examples:
/subscription-data/{ueId}/authentication-data/authentication-subscription defines
only get and patch; .../context-data/amf-3gpp-access only get, put and patch;
.../{servingPlmnId}/provisioned-data/am-data only get;
.../context-data/smf-registrations only get.
Source: TS 29.500 clause 5.2.7.2 - "If the NF supports the HTTP method for
several resources in the API, but not for the target resource of a given HTTP
request, the NF shall reject the request with ... 405 Method Not Allowed"; and
"A request using an HTTP method which is not supported by any resource of a given
5GC SBI API shall be rejected with ... 501 Not Implemented".

Fires when the method is one of GET/PUT/POST/PATCH/DELETE and is absent from the
method list of every most-specific matching template.  OPTIONS and HEAD are never
judged: TS 29.500 clause 6.9.2 says OPTIONS "may be used by a NF Service Consumer
to determine the communication options supported by a NF Service Producer for a
target resource", and HEAD is the bodyless form of GET (IETF RFC 9110).

--------------------------------------------------------------------------------
C9  A required query parameter is absent
--------------------------------------------------------------------------------
Source: every parameter with `in: query` and `required: true` in
TS29505_Subscription_Data.yaml:
  GET /subscription-data/shared-data                     -> shared-data-ids
  GET/DELETE /subscription-data/subs-to-notify           -> ue-id
  GET /subscription-data/{ueId}/context-data             -> context-dataset-names
  GET /subscription-data/{ueId}/nidd-authorization-data  -> single-nssai, dnn,
                                                            mtc-provider-information
  GET /subscription-data/{ueId}/service-specific-authorization-data/{serviceType}
                                                         -> single-nssai, dnn
  GET /subscription-data/group-data/5g-vn-groups/internal        -> internal-group-ids
  GET /subscription-data/group-data/mbs-group-membership/internal -> internal-group-ids
Source: TS 29.500 clause 5.2.7.1, MANDATORY_IE_MISSING (400 Bad Request), and
clause 5.2.7.2 on query parameters not compliant with the OpenAPI schema.

Fires when no most-specific matching template+method has all of its required
query parameter names present in the request's query string.

--------------------------------------------------------------------------------
C10  A PATCH body that is not a JSON Patch document
--------------------------------------------------------------------------------
Source: all 25 PATCH request bodies in TS29505_Subscription_Data.yaml use the
media type `application/json-patch+json` with `schema: type: array, items:
$ref TS29571_CommonData.yaml#/components/schemas/PatchItem`; no subscription-data
resource defines `application/merge-patch+json`.
Source: IETF RFC 6902 clause 3-4 - a JSON Patch document is an array of objects,
each of which must have "op" and "path" members.  TS 29.500 clause 5.2.7.2
requires 415 with Accept-Patch for an unsupported patch document.

Fires only when `raw_body` is present and parses as JSON, and the parsed value is
not an array, or an element is not an object, or an element lacks "op" or
"path".  An absent or unparseable body is never judged.

--------------------------------------------------------------------------------
C11  A required body property is absent
--------------------------------------------------------------------------------
Source: the top-level `required:` lists of the request-body schemas that
TS29505_Subscription_Data.yaml defines itself (schemas $ref'd out to files not
present in spec/openapi are not judged):
  PUT .../ue-update-confirmation-data/sor-data           SorData
  PUT .../ue-update-confirmation-data/upu-data           UpuData
  PUT .../ue-update-confirmation-data/subscribed-snssais NssaiAckData
  PUT .../ue-update-confirmation-data/subscribed-cag     CagAckData
        -> provisioningTime, ueUpdateStatus
  POST /subscription-data/subs-to-notify                 SubscriptionDataSubscriptions
        -> monitoredResourceUris, callbackReference
  PUT .../ee-subscriptions/{subsId}/smf-subscriptions    SmfSubscriptionInfo
        -> smfSubscriptionList          (both the {ueId} and group-data trees)
  PUT .../ee-subscriptions/{subsId}/hss-subscriptions    HssSubscriptionInfo
  PUT .../sdm-subscriptions/{subsId}/hss-sdm-subscriptions
        -> hssSubscriptionList
  PUT .../context-data/nidd-authorizations               NiddAuthorizationInfo
        -> niddAuthorizationList
  PUT .../context-data/service-specific-authorizations/{serviceType}
                                                         ServiceSpecificAuthorizationInfo
        -> serviceSpecificAuthorizationList
Source: TS 29.500 clause 5.2.7.1, MANDATORY_IE_MISSING - "A mandatory IE (within
the JSON body ...) ... is not included in the request".

Fires only when `raw_body` is present, parses as a JSON object, and a listed
required property is missing.  `raw_body` is usually null (data/schema.md), and
an absent body is never treated as evidence.

--------------------------------------------------------------------------------
Deliberately not written
--------------------------------------------------------------------------------
- Anything about how often, how fast, how many, or how recently: forbidden here
  and covered by another layer.
- A mismatch between `user_agent` and `src_nf`: with the SCP relaying every hop,
  the wire source is the SCP while the User-Agent still names the original
  consumer, so the mismatch is the normal case.
- The ueId / servingPlmnId value formats: their schemas (Supi, VarUeId, PlmnId in
  TS29571_CommonData.yaml) are not in spec/openapi, and the Supi pattern ends in
  a catch-all alternative, so no assertion can be checked against a source here.
- Missing request bodies on PUT/POST/PATCH: data/schema.md says `raw_body` is
  usually null, so absence is a property of the capture, not of the request.
- Create/Delete being listed in TS 23.502 Table 5.2.12.1-1 with NEF as example
  consumer: that column is illustrative ("Example Consumer(s)") and operations.md
  explicitly lists UDM -> UDR Create and Delete, so it forbids nothing.
- oAuth2 scopes from TS 29.504 `securitySchemes`: the security scheme offers `{}`
  (no security) as an alternative, and no token is observable in this stream.
"""
