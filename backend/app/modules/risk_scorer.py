"""
Risk Scorer Module
------------------
Converts raw scan results into structured findings with severity,
explanation, remediation and an overall security score (0–100 / A–F).

Scoring policy (documented for demonstration)
==============================================
Base score: 100 points.

Each finding carries a severity with a deduction weight:

    critical  40
    high      20
    medium    10
    low        5
    info       0  (no deduction)

De-duplication rules (a vulnerability is only deducted once, or at a
reduced rate for repeat occurrences of the SAME underlying class):

    1. Zone transfer exposure (AXFR): the first vulnerable nameserver
       deducts the full critical weight (40). Each additional vulnerable
       nameserver deducts 10 additional points (same underlying
       misconfiguration, wider blast radius).
    2. Expired RRSIG signatures: at most one deduction regardless of how
       many signatures are expired (same rollover failure).
    3. Deprecated algorithms: at most one deduction per distinct algorithm
       (the remediation is a single algorithm rollover).

Classification types (so failed assessments are never reported as
confirmed vulnerabilities):

    vulnerability - confirmed, evidence-backed security weakness
    warning       - security configuration warning (e.g. DNSSEC not enabled)
    incomplete    - assessment could not be completed (network/timeout);
                    zero deduction, shown separately in the UI

Score is clamped to [0, 100]. Grade thresholds:

    A >= 90, B >= 75, C >= 60, D >= 45, F below 45.
"""
from typing import List, Optional
import uuid


# ------------------------- Scoring configuration -------------------------

SEVERITY_SCORES = {
    "critical": 40,
    "high": 20,
    "medium": 10,
    "low": 5,
    "info": 0,
}

# Repeat-occurrence deduction for the same vulnerability class (AXFR exposure).
AXFR_REPEAT_DEDUCTION = 10

GRADE_THRESHOLDS = [
    (90, "A"),
    (75, "B"),
    (60, "C"),
    (45, "D"),
    (0, "F"),
]


def _grade(score: float) -> str:
    for threshold, letter in GRADE_THRESHOLDS:
        if score >= threshold:
            return letter
    return "F"


def _finding(
    title: str,
    severity: str,
    affected: str,
    evidence: str,
    explanation: str,
    remediation: str,
    rfc: Optional[str] = None,
    finding_type: str = "vulnerability",
) -> dict:
    return {
        "id": str(uuid.uuid4()),
        "title": title,
        "severity": severity,
        "finding_type": finding_type,
        "affected": affected,
        "evidence": evidence,
        "explanation": explanation,
        "remediation": remediation,
        "rfc": rfc or "",
    }


def score_results(
    domain: str,
    ns_records: list,       # List[NameserverInfo.to_dict()]
    axfr_results: list,     # List[AXFRResult.to_dict()] — may be empty
    dnssec: Optional[dict], # DNSSECResult.to_dict() — may be None
    opt_zone_transfer: bool,
    opt_dnssec: bool,
) -> dict:
    """Return {score: float, grade: str, findings: List[dict]}"""
    findings: List[dict] = []
    deductions: float = 0.0

    # ------------------------------------------------------------------ NS
    total_ns = len(ns_records)

    if total_ns == 0:
        findings.append(
            _finding(
                title="No Nameservers Discovered",
                severity="critical",
                affected=domain,
                evidence="NS lookup returned no records.",
                explanation="Without nameservers the domain cannot resolve. This may indicate a misconfiguration at the registrar.",
                remediation="Ensure at least two NS records are published for your domain.",
                rfc="RFC 1035 §3.3.11",
            )
        )
        deductions += SEVERITY_SCORES["critical"]

    if total_ns == 1:
        findings.append(
            _finding(
                title="Single Nameserver (No Redundancy)",
                severity="low",
                finding_type="warning",
                affected=ns_records[0]["hostname"] if ns_records else domain,
                evidence=f"Only 1 NS record found: {ns_records[0]['hostname'] if ns_records else ''}",
                explanation="A single nameserver is a single point of failure. Outages or attacks can make the domain unresolvable.",
                remediation="Add a second (or third) authoritative nameserver on a different network/ASN.",
                rfc="RFC 2182 §3",
            )
        )
        deductions += SEVERITY_SCORES["low"]

    # Check if all nameservers share the same /24 subnet
    ipv4_nets = []
    for ns in ns_records:
        for ip in ns.get("ipv4", []):
            parts = ip.split(".")
            if len(parts) == 4:
                ipv4_nets.append(".".join(parts[:3]))
    if len(ipv4_nets) > 1 and len(set(ipv4_nets)) == 1:
        findings.append(
            _finding(
                title="All Nameservers on Same /24 Subnet",
                severity="medium",
                finding_type="warning",
                affected=", ".join(ns["hostname"] for ns in ns_records),
                evidence=f"All NS IPv4 addresses share subnet {ipv4_nets[0]}.0/24",
                explanation="Nameservers on the same subnet share the same failure domain. A single network outage or DDoS can take all servers offline simultaneously.",
                remediation="Distribute nameservers across geographically separated network providers / ASNs.",
                rfc="RFC 2182 §3",
            )
        )
        deductions += SEVERITY_SCORES["medium"]

    # Unresponsive nameservers — an INCOMPLETE ASSESSMENT, not a confirmed
    # vulnerability. Only reported when the server failed to answer ANY
    # DNS query over UDP and TCP (see ns_discovery for status semantics).
    for ns in ns_records:
        has_ip = bool(ns.get("ipv4") or ns.get("ipv6"))
        if has_ip and not ns.get("responsive") and not ns.get("reachable"):
            label = ns.get("soa_status_label") or "No response to SOA probe"
            findings.append(
                _finding(
                    title="Nameserver Unresponsive (Assessment Incomplete)",
                    severity="low",
                    finding_type="incomplete",
                    affected=ns["hostname"],
                    evidence=(
                        f"{label}. IPs: {', '.join((ns.get('ipv4') or []) + (ns.get('ipv6') or []))}. "
                        f"TCP/53: {ns.get('tcp_connect') or 'not tested'}."
                    ),
                    explanation=(
                        "The nameserver did not answer any DNS query, so it could not be "
                        "assessed. This may be a firewall block, a dead server, or a network "
                        "restriction — it is NOT a confirmed vulnerability."
                    ),
                    remediation="Investigate the nameserver for firewall rules, process failures, or network issues, then re-run the audit.",
                    rfc="RFC 1034 §4.3.5",
                )
            )
            # Incomplete assessments carry zero deduction.

    # ------------------------------------------------------------------ AXFR
    if opt_zone_transfer:
        vulnerable_count = 0
        for axfr in axfr_results:
            if axfr.get("vulnerable") or axfr.get("status") == "vulnerable":
                vulnerable_count += 1
                findings.append(
                    _finding(
                        title="Zone Transfer Allowed (AXFR Exposed)",
                        severity="critical",
                        affected=f"{axfr['nameserver']} ({axfr['ip']})",
                        evidence=(
                            f"Unauthorised AXFR over TCP to {axfr['ip']} succeeded and "
                            f"returned {axfr.get('record_count', '?')} records. "
                            f"Completed in {axfr.get('duration_ms', '?')} ms."
                        ),
                        explanation=(
                            "An open zone transfer allows any host on the internet to download your complete "
                            "zone file, revealing all hostnames, IP addresses and mail server configurations. "
                            "Attackers use this for reconnaissance (CVE-1999-0532)."
                        ),
                        remediation=(
                            "Restrict zone transfers using `allow-transfer` ACLs in BIND, PowerDNS or other software. "
                            "Only permit trusted secondary nameserver IPs. Consider TSIG (Transaction Signatures, RFC 2845) "
                            "for authenticated zone transfers."
                        ),
                        rfc="RFC 5936 §2.2; RFC 2845",
                    )
                )
        if vulnerable_count:
            # First occurrence: full weight. Additional occurrences of the
            # same misconfiguration: reduced weight (de-duplication rule 1).
            deductions += SEVERITY_SCORES["critical"]
            deductions += max(0, vulnerable_count - 1) * AXFR_REPEAT_DEDUCTION

    # ------------------------------------------------------------------ DNSSEC
    if opt_dnssec and dnssec:
        if not dnssec.get("enabled"):
            findings.append(
                _finding(
                    title="DNSSEC Not Enabled",
                    severity="medium",
                    finding_type="warning",
                    affected=domain,
                    evidence="No DNSKEY records returned by the resolver.",
                    explanation=(
                        "Without DNSSEC, DNS responses can be forged (Kaminsky attack, cache poisoning). "
                        "An attacker on-path or with access to a resolver cache can redirect users to malicious servers."
                    ),
                    remediation=(
                        "Enable DNSSEC at your DNS hosting provider. Sign your zone with ECDSAP256SHA256 (alg 13) or "
                        "ED25519 (alg 15). Publish the DS record at your domain registrar to complete the chain of trust."
                    ),
                    rfc="RFC 4033; RFC 9364",
                )
            )
            deductions += SEVERITY_SCORES["medium"]
        else:
            if dnssec.get("ds_status") == "missing":
                findings.append(
                    _finding(
                        title="DS Record Missing at Parent (Unsigned Delegation)",
                        severity="high",
                        finding_type="warning",
                        affected=domain,
                        evidence=(
                            "DNSKEY records exist but the parent zone returned no DS record "
                            "(NODATA answer from the parent delegation)."
                        ),
                        explanation=(
                            "Without a DS record at the parent zone, the chain of trust is not established. "
                            "Validating resolvers treat the domain as insecure despite it being signed, "
                            "so the signatures provide no protection."
                        ),
                        remediation=(
                            "Log in to your domain registrar and publish the DS record (derived from your KSK). "
                            "Most modern registrars offer a DNSSEC section in their domain management panel."
                        ),
                        rfc="RFC 4034 §5; RFC 4035 §2.4",
                    )
                )
                deductions += SEVERITY_SCORES["high"]
            elif dnssec.get("ds_status") == "error":
                findings.append(
                    _finding(
                        title="DS Lookup at Parent Failed (Assessment Incomplete)",
                        severity="low",
                        finding_type="incomplete",
                        affected=domain,
                        evidence=str(dnssec.get("ds_error") or "DS query error"),
                        explanation="The DS record at the parent could not be retrieved, so the delegation status could not be determined. This is not a confirmed vulnerability.",
                        remediation="Re-run the audit when the resolver is reachable.",
                        rfc="RFC 4034 §5",
                    )
                )

            if dnssec.get("ds_matched_dnskey") is False and dnssec.get("ds_present_at_parent"):
                findings.append(
                    _finding(
                        title="DS/DNSKEY Digest Mismatch (Bogus Delegation)",
                        severity="high",
                        affected=domain,
                        evidence="DS record(s) present at parent, but the digest does not match any KSK in the DNSKEY set.",
                        explanation=(
                            "A mismatch between the published DS hash and the DNSKEY record causes DNSSEC-aware "
                            "resolvers to return SERVFAIL, making the domain unreachable for validating clients."
                        ),
                        remediation=(
                            "Re-generate the DS record from your current KSK and update it at the registrar. "
                            "If you recently rolled keys, ensure the old DS is replaced with the new one and that "
                            "TTL has expired before removing the old key (RFC 7583 key rollover procedure)."
                        ),
                        rfc="RFC 4035 §5; RFC 7583",
                    )
                )
                deductions += SEVERITY_SCORES["high"]

            if dnssec.get("rrsig_expired"):
                findings.append(
                    _finding(
                        title="Expired RRSIG Signatures",
                        severity="high",
                        affected=domain,
                        evidence="; ".join(
                            f"RRSIG covering {e.get('type_covered')} (key tag {e.get('key_tag')}) "
                            f"expired {e.get('expiration')}"
                            for e in dnssec["rrsig_expired"]
                        ),
                        explanation=(
                            "DNSSEC-aware resolvers will reject responses with expired RRSIG records, "
                            "resulting in SERVFAIL for all clients with DNSSEC validation enabled."
                        ),
                        remediation=(
                            "Ensure your DNS signing process re-signs zone records before they expire. "
                            "Automate re-signing with a cron job or use an RFC 7583-compliant key management system. "
                            "Typical signature validity: 2–4 weeks with re-signing 1 week before expiry."
                        ),
                        rfc="RFC 4034 §3.1.5; RFC 7583",
                    )
                )
                # De-duplication rule 2: one deduction regardless of count.
                deductions += SEVERITY_SCORES["high"]

            if dnssec.get("rrsig_not_yet_valid"):
                findings.append(
                    _finding(
                        title="RRSIG Signatures Not Yet Valid",
                        severity="medium",
                        finding_type="warning",
                        affected=domain,
                        evidence="; ".join(
                            f"RRSIG covering {e.get('type_covered')} (key tag {e.get('key_tag')}) "
                            f"not valid until {e.get('inception')}"
                            for e in dnssec["rrsig_not_yet_valid"]
                        ),
                        explanation="Signatures whose inception time is in the future are rejected by validating resolvers (clock skew or misconfigured signing).",
                        remediation="Check clock synchronisation and re-sign the zone with correct inception times (RFC 4034 §3.1.5).",
                        rfc="RFC 4034 §3.1.5",
                    )
                )
                deductions += SEVERITY_SCORES["medium"]

            # De-duplication rule 3: one deduction per distinct algorithm.
            seen_deprecated_algs = set()
            for issue in dnssec.get("algorithm_issues", []):
                sev = issue.get("severity", "medium")
                alg = issue.get("algorithm_number")
                first_of_alg = alg not in seen_deprecated_algs
                seen_deprecated_algs.add(alg)
                findings.append(
                    _finding(
                        title=f"Weak/Deprecated DNSSEC Algorithm: {issue.get('algorithm')}",
                        severity=sev,
                        finding_type="warning",
                        affected=domain,
                        evidence=issue.get("evidence") or (
                            f"{issue.get('record', 'DNSKEY')} key tag {issue.get('key_tag')}: {issue.get('issue')}"
                        ),
                        explanation=(
                            "Deprecated algorithms such as RSASHA1 provide weaker security guarantees and "
                            "may not be accepted by all validating resolvers. RFC 8624 recommends ECDSAP256SHA256 or ED25519."
                        ),
                        remediation=(
                            "Perform a DNSSEC algorithm rollover (RFC 6781) to migrate to alg 13 (ECDSAP256SHA256) "
                            "or alg 15 (ED25519). Follow a key rollover procedure to avoid SERVFAIL during transition."
                        ),
                        rfc="RFC 8624; RFC 6781",
                    )
                )
                if first_of_alg:
                    deductions += SEVERITY_SCORES.get(sev, 0)

            if not dnssec.get("nsec_nsec3_present"):
                findings.append(
                    _finding(
                        title="NSEC/NSEC3 Records Not Detected",
                        severity="low",
                        finding_type="warning",
                        affected=domain,
                        evidence="Neither NSEC (at apex) nor NSEC3PARAM records were returned by the resolver.",
                        explanation=(
                            "NSEC/NSEC3 records provide authenticated denial-of-existence. Without them, "
                            "DNSSEC validation for non-existent names may not work correctly."
                        ),
                        remediation=(
                            "Re-sign the zone ensuring NSEC or NSEC3 records are generated. "
                            "NSEC3 (RFC 5155) is preferred to prevent zone enumeration."
                        ),
                        rfc="RFC 4034 §4; RFC 5155",
                    )
                )
                deductions += SEVERITY_SCORES["low"]

    # ------------------------------------------------------------------ Score
    score = 100.0 - deductions
    score = max(0.0, min(100.0, score))
    return {
        "score": round(score, 1),
        "grade": _grade(score),
        "findings": findings,
    }
