"""
Risk Scorer Module
------------------
Converts raw scan results into structured findings with severity,
explanation, remediation and an overall security score (0–100 / A–F).
"""
from typing import List, Optional
import uuid


SEVERITY_SCORES = {
    "critical": 40,
    "high": 20,
    "medium": 10,
    "low": 5,
}

GRADE_THRESHOLDS = [
    (90, "A"),
    (75, "B"),
    (60, "C"),
    (45, "D"),
    (0,  "F"),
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
) -> dict:
    return {
        "id": str(uuid.uuid4()),
        "title": title,
        "severity": severity,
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
    reachable = [ns for ns in ns_records if ns.get("reachable")]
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
                affected=ns_records[0]["hostname"] if ns_records else domain,
                evidence=f"Only 1 NS record found: {ns_records[0]['hostname'] if ns_records else ''}",
                explanation="A single nameserver is a single point of failure. Outages or attacks can make the domain unresolvable.",
                remediation="Add a second (or third) authoritative nameserver on a different network/ASN.",
                rfc="RFC 1034 §4.1",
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
                affected=", ".join(ns["hostname"] for ns in ns_records),
                evidence=f"All NS IPv4 addresses share subnet {ipv4_nets[0]}.0/24",
                explanation="Nameservers on the same subnet share the same failure domain. A single network outage or DDoS can take all servers offline simultaneously.",
                remediation="Distribute nameservers across geographically separated network providers / ASNs.",
                rfc="RFC 2182 §3",
            )
        )
        deductions += SEVERITY_SCORES["medium"]

    # Unreachable nameservers
    for ns in ns_records:
        if not ns.get("reachable") and ns.get("ipv4") or ns.get("ipv6"):
            findings.append(
                _finding(
                    title="Nameserver Unresponsive",
                    severity="medium",
                    affected=ns["hostname"],
                    evidence=ns.get("error", "No response to probe"),
                    explanation="An unresponsive nameserver may cause intermittent resolution failures for end users.",
                    remediation="Investigate the nameserver for firewall rules, process failures, or network issues.",
                    rfc="RFC 1034 §4.3.5",
                )
            )
            deductions += SEVERITY_SCORES["medium"]

    # ------------------------------------------------------------------ AXFR
    if opt_zone_transfer:
        for axfr in axfr_results:
            if axfr.get("status") == "vulnerable":
                findings.append(
                    _finding(
                        title="Zone Transfer Allowed (AXFR Exposed)",
                        severity="critical",
                        affected=f"{axfr['nameserver']} ({axfr['ip']})",
                        evidence=(
                            f"AXFR to {axfr['ip']} succeeded and returned "
                            f"{axfr.get('record_count', '?')} records."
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
                deductions += SEVERITY_SCORES["critical"]

    # ------------------------------------------------------------------ DNSSEC
    if opt_dnssec and dnssec:
        if not dnssec.get("enabled"):
            findings.append(
                _finding(
                    title="DNSSEC Not Enabled",
                    severity="medium",
                    affected=domain,
                    evidence="No DNSKEY records found.",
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
            if not dnssec.get("ds_present_at_parent"):
                findings.append(
                    _finding(
                        title="DS Record Missing at Parent",
                        severity="high",
                        affected=domain,
                        evidence="DNSKEY exists but no DS record found at parent zone.",
                        explanation=(
                            "Without a DS record at the parent zone, the chain of trust is broken. Validating resolvers "
                            "will treat the domain as insecure despite it being signed."
                        ),
                        remediation=(
                            "Log in to your domain registrar and publish the DS record (derived from your KSK). "
                            "Most modern registrars offer a DNSSEC section in their domain management panel."
                        ),
                        rfc="RFC 4034 §5; RFC 4035 §2.4",
                    )
                )
                deductions += SEVERITY_SCORES["high"]

            if dnssec.get("ds_present_at_parent") and not dnssec.get("signature_valid"):
                findings.append(
                    _finding(
                        title="DS/DNSKEY Digest Mismatch",
                        severity="high",
                        affected=domain,
                        evidence="DS record present but validation against DNSKEY failed.",
                        explanation=(
                            "A mismatch between the published DS hash and the DNSKEY record causes DNSSEC-aware "
                            "resolvers to return SERVFAIL, making the domain unreachable for secure clients."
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

            for expired in dnssec.get("rrsig_expired", []):
                findings.append(
                    _finding(
                        title="Expired RRSIG Signature",
                        severity="high",
                        affected=domain,
                        evidence=(
                            f"RRSIG covering {expired.get('type_covered')} "
                            f"(key tag {expired.get('key_tag')}) expired on {expired.get('expiration')}."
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
                deductions += SEVERITY_SCORES["high"]

            for issue in dnssec.get("algorithm_issues", []):
                sev = issue.get("severity", "medium")
                findings.append(
                    _finding(
                        title=f"Weak/Deprecated DNSSEC Algorithm: {issue.get('algorithm')}",
                        severity=sev,
                        affected=domain,
                        evidence=f"Key tag {issue.get('key_tag')}: {issue.get('issue')}",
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
                deductions += SEVERITY_SCORES[sev]

            if not dnssec.get("nsec_nsec3_present"):
                findings.append(
                    _finding(
                        title="NSEC/NSEC3 Records Not Detected",
                        severity="low",
                        affected=domain,
                        evidence="Neither NSEC nor NSEC3 records were found.",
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
    score = max(0.0, 100.0 - deductions)
    return {
        "score": round(score, 1),
        "grade": _grade(score),
        "findings": findings,
    }
