"""Operator's environment settings — the first part of the baseline security layer.

These are decided when the core network is deployed, before any traffic is seen, and
are not produced by the agent:

1. which network functions (NFs) are deployed and which NF pair talks on each interface;
2. whether the interface is mediated by the Service Communication Proxy (SCP).

Together they give a finite set of allowed hops per interface. A hop outside that set
raises an alarm at the first request; there is no threshold and no window.

    from deployment import hop_rule
    bad = hop_rule("N8")      # function: event -> True if the hop is not allowed
"""

PROXY = "SCP"

# NF pair of each interface, taken from the deployment.
NF_PAIR = {
    "N7":   ("SMF", "PCF"),   "N8":   ("AMF", "UDM"),
    "N10":  ("SMF", "UDM"),   "N11":  ("AMF", "SMF"),
    "N12":  ("AMF", "AUSF"),  "N15":  ("AMF", "PCF"),
    "N35":  ("UDM", "UDR"),   "N36":  ("PCF", "UDR"),
    "Nbsf": ("PCF", "BSF"),
    "Nnrf": None,             # every NF calls the NRF, and may do so directly
}
SCP_MEDIATED = {k: k != "Nnrf" for k in NF_PAIR}

# NFs that exist in this deployment.
DEPLOYED = {"AMF", "AUSF", "BSF", "NRF", "NSSF", "PCF", "SCP", "SMF", "UDM", "UDR"}


def hop_rule(iface):
    """Return a function that is True for a hop the deployment does not allow."""
    pair = NF_PAIR.get(iface)
    mediated = SCP_MEDIATED.get(iface, True)
    allowed = ({h for nf in pair for h in ((nf, PROXY), (PROXY, nf))} | {(PROXY, PROXY)}
               if pair else None)

    def bad(e):
        src, dst = e.get("src_nf"), e.get("dst_nf")
        if not src or not dst:
            return False              # a record with one end unseen is not judged
        src, dst = str(src), str(dst)
        if not mediated or allowed is None:
            return not (src in DEPLOYED and dst in DEPLOYED)
        return (src, dst) not in allowed

    return bad
