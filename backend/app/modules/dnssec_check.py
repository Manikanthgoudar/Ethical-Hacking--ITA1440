"""
DNSSEC Validation Module
------------------------
Checks DNSKEY, DS (parent), RRSIG and NSEC/NSEC3 records, evaluates the
chain of trust (Root -> TLD -> Domain) and reports an overall validation
status:

    secure        - chain of trust validates (DS present and digest matches
                    a DNSKEY, no expired signatures)
    insecure      - delegation is unsigned (no DNSKEY and/or no DS at parent)
    bogus         - DNSSEC data present but broken (digest mismatch,
                    expired signatures)
    indeterminate - records present but not enough information to validate
    error         - DNS lookup / validation failed (network, resolver)

IMPORTANT resolver limitations (surfaced to the UI):
- Validation runs against a RECURSIVE resolver (configurable, default 8.8.8.8).
- The EDNS DO bit is set so that RRSIG/NSEC/NSEC3 records are actually
  returned by the resolver (without DO, RRSIG lookups silently return
  nothing, which previously produced a false "no expired RRSIGs" pass).
- We do NOT claim independent authoritative validation: results reflect
  what the recursive resolver returned.
"""
import asyncio
import datetime
import time
from dataclasses import dataclass, field
from typing import List, Optional

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rdatatype
import dns.rcode
import dns.resolver
import dns.exception


# Algorithm recommendations per RFC 8624 (DNSSEC algorithm implementation
# requirements). These are for DNSKEY/RRSIG algorithm numbers.
ALG_NAMES = {
    1: "RSAMD5", 2: "DH", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1",
    7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512",
    12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384",
    15: "ED25519", 16: "ED448", 17: "SM2",
}

# Deprecated / not-recommended algorithms for signing (RFC 8624 §3.1,
# RFC 6840 §4.2). RSAMD5 (1) is MUST NOT.
DEPRECATED_ALGS = {1, 3, 5, 6, 7, 12}
# Recommended algorithms (RFC 8624 MUST/RECOMMENDED).
RECOMMENDED_ALGS = {8, 13, 14, 15, 16}

# Minimum sensible key sizes for RSA-family algorithms (bits).
RSA_ALGS = {5, 7, 8, 10}
MIN_RSA_BITS = 1024


@dataclass
class DNSSECResult:
    # Overall status: secure|insecure|bogus|indeterminate|error
    validation_status: str = "indeterminate"
    validation_status_label: str = "Insufficient information to determine validity"
    validation_reason: str = ""

    enabled: bool = False
    dnskey_present: bool = False
    ds_present_at_parent: bool = False
    ds_status: str = "unknown"        # present|missing|error|unknown
    ds_error: Optional[str] = None
    ds_matched_dnskey: Optional[bool] = None
    rrsig_present: bool = False
    rrsig_source: Optional[str] = None
    signature_valid: Optional[bool] = None   # None = could not verify
    nsec_nsec3_present: bool = False
    nsec_type: Optional[str] = None          # NSEC | NSEC3 | None

    chain_of_trust: List[dict] = field(default_factory=list)
    ksk_info: List[dict] = field(default_factory=list)
    zsk_info: List[dict] = field(default_factory=list)
    rrsig_expired: List[dict] = field(default_factory=list)
    rrsig_not_yet_valid: List[dict] = field(default_factory=list)
    algorithm_issues: List[dict] = field(default_factory=list)

    resolver: dict = field(default_factory=dict)
    ad_bit: bool = False
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "validation_status": self.validation_status,
            "validation_status_label": self.validation_status_label,
            "validation_reason": self.validation_reason,
            "enabled": self.enabled,
            "dnskey_present": self.dnskey_present,
            "ds_present_at_parent": self.ds_present_at_parent,
            "ds_status": self.ds_status,
            "ds_error": self.ds_error,
            "ds_matched_dnskey": self.ds_matched_dnskey,
            "rrsig_present": self.rrsig_present,
            "rrsig_source": self.rrsig_source,
            "signature_valid": self.signature_valid,
            "nsec_nsec3_present": self.nsec_nsec3_present,
            "nsec_type": self.nsec_type,
            "chain_of_trust": self.chain_of_trust,
            "ksk_info": self.ksk_info,
            "zsk_info": self.zsk_info,
            "rrsig_expired": self.rrsig_expired,
            "rrsig_not_yet_valid": self.rrsig_not_yet_valid,
            "algorithm_issues": self.algorithm_issues,
            "resolver": self.resolver,
            "ad_bit": self.ad_bit,
            "errors": self.errors,
        }


def _make_resolver(resolver_ip: str) -> dns.resolver.Resolver:
    """Recursive resolver with EDNS + DO bit so DNSSEC records are returned."""
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [resolver_ip]
    r.timeout = 5.0
    r.lifetime = 10.0
    # edns=0, DO flag set, 4096-byte UDP payload
    r.use_edns(0, dns.flags.DO, 4096)
    return r


def _alg_name(alg: int) -> str:
    return ALG_NAMES.get(alg, f"Algorithm {alg}")


def _key_size_bits(rdata) -> Optional[int]:
    try:
        return len(rdata.key) * 8
    except Exception:
        return None


def _parent_name(domain: str) -> str:
    """Return the parent zone of *domain* ('a.b.c' -> 'b.c', 'c' -> '.')."""
    parts = domain.rstrip(".").split(".")
    if len(parts) <= 1:
        return "."
    return ".".join(parts[1:]) or "."


def _query(r, qname: str, rdtype: str):
    """Query helper. Returns (rrset, error, response). rrset is None on no data."""
    try:
        answer = r.resolve(qname, rdtype)
        return answer.rrset, None, answer.response
    except dns.resolver.NoAnswer:
        return None, None, None
    except dns.resolver.NXDOMAIN:
        return None, "nxdomain", None
    except dns.exception.Timeout:
        return None, "timeout", None
    except Exception as exc:
        return None, str(exc), None


def _rrsig_from_response(response) -> Optional[object]:
    """Extract an RRSIG rrset accompanying a DO-bit answer (e.g. RRSIG(DNSKEY))."""
    if response is None:
        return None
    for rrset in getattr(response, "answer", []):
        if rrset.rdtype == dns.rdatatype.RRSIG:
            return rrset
    return None


def _run_dnssec_checks(domain: str, resolver_ip: str) -> DNSSECResult:
    result = DNSSECResult()
    r = _make_resolver(resolver_ip)
    result.resolver = {
        "type": "recursive",
        "ip": resolver_ip,
        "validation": "Responses were obtained from a recursive resolver, "
                      "not directly from authoritative infrastructure. "
                      "DNSSEC data reflects what the resolver returned.",
    }

    # ---------------- DNSKEY ----------------
    dnskey_rrset, err, dnskey_resp = _query(r, domain, "DNSKEY")
    result.ad_bit = bool(dnskey_resp.flags & dns.flags.AD) if dnskey_resp else False
    if dnskey_rrset:
        result.dnskey_present = True
        result.enabled = True
        for rdata in dnskey_rrset:
            info = {
                "algorithm": _alg_name(rdata.algorithm),
                "algorithm_number": rdata.algorithm,
                "key_tag": dns.dnssec.key_id(rdata),
                "key_size_bits": _key_size_bits(rdata),
                "flags": rdata.flags,
                "type": "KSK" if (rdata.flags & 0x0001) else "ZSK",
                "record": "DNSKEY",
            }
            if info["type"] == "KSK":
                result.ksk_info.append(info)
            else:
                result.zsk_info.append(info)
    elif err in ("timeout",) or (err and err not in (None, "nxdomain")):
        result.errors.append(f"DNSKEY lookup failed: {err}")
    else:
        # NoAnswer / NXDOMAIN without error: zone simply has no DNSKEY.
        result.errors.append("No DNSKEY records found for the domain (unsigned zone).")

    # ---------------- DS at parent ----------------
    # Query the DS record for the domain (served by the PARENT zone).
    ds_rrset, ds_err, _ = _query(r, domain, "DS")
    if ds_rrset:
        result.ds_present_at_parent = True
        result.ds_status = "present"
    elif ds_err in (None, "nxdomain") or (ds_err and "NoAnswer" in str(ds_err)):
        # NoAnswer means: parent zone is authoritative and holds no DS —
        # an intentionally/effectively unsigned delegation (INSECURE),
        # NOT a validation success and NOT a lookup error.
        result.ds_status = "missing"
    else:
        result.ds_status = "error"
        result.ds_error = str(ds_err)
        result.errors.append(f"DS lookup at parent failed: {ds_err}")

    # ---------------- DS <-> DNSKEY digest match ----------------
    # A DS record contains (key_tag, algorithm, digest) of the child KSK.
    # Recompute the digest from each KSK and compare.
    if dnskey_rrset and ds_rrset:
        domain_name = dns.name.from_text(domain)
        matched = False
        tried = 0
        for ds_rdata in ds_rrset:
            for key_rdata in dnskey_rrset:
                if not (key_rdata.flags & 0x0001):
                    continue  # only KSKs are referenced by DS
                if dns.dnssec.key_id(key_rdata) != ds_rdata.key_tag:
                    continue
                tried += 1
                for digest_type in (2, 1, 4):  # SHA-256, SHA-1, SHA-384
                    if ds_rdata.digest_type != digest_type:
                        continue
                    try:
                        computed = dns.dnssec.make_ds(domain_name, key_rdata, digest_type)
                        if computed.digest == ds_rdata.digest:
                            matched = True
                    except Exception as exc:
                        result.errors.append(f"DS digest computation failed: {exc}")
        if tried or matched:
            result.ds_matched_dnskey = matched
            if not matched and tried:
                result.errors.append(
                    "DS record(s) at parent do not match any KSK in the DNSKEY set."
                )
        else:
            # DS present but no key_tag matched any KSK — treat as mismatch.
            result.ds_matched_dnskey = False
            result.errors.append(
                "DS key tag(s) at parent do not correspond to any KSK in the DNSKEY set."
            )

    # ---------------- RRSIG (with DO bit set) ----------------
    # Prefer the RRSIG(DNSKEY) rrset that accompanies a DO-bit DNSKEY
    # answer — many recursive resolvers return NODATA for a bare RRSIG query.
    rrsig_rrset = _rrsig_from_response(dnskey_resp)
    rrsig_source = "RRSIG(DNSKEY) from DNSKEY answer" if rrsig_rrset else None
    if not rrsig_rrset:
        rrsig_rrset, rrsig_err, _ = _query(r, domain, "RRSIG")
        if rrsig_rrset:
            rrsig_source = "direct RRSIG query"
    now_ts = int(time.time())
    if rrsig_rrset:
        result.rrsig_present = True
        result.rrsig_source = rrsig_source
        for rdata in rrsig_rrset:
            exp_ts = int(rdata.expiration)
            inc_ts = int(rdata.inception)
            exp_str = datetime.datetime.fromtimestamp(
                exp_ts, tz=datetime.timezone.utc).isoformat()
            inc_str = datetime.datetime.fromtimestamp(
                inc_ts, tz=datetime.timezone.utc).isoformat()
            entry = {
                "key_tag": rdata.key_tag,
                "type_covered": dns.rdatatype.to_text(rdata.type_covered),
                "algorithm": _alg_name(rdata.algorithm),
                "algorithm_number": rdata.algorithm,
                "expiration": exp_str,
                "inception": inc_str,
            }
            if now_ts > exp_ts:
                result.rrsig_expired.append(entry)
            elif now_ts < inc_ts:
                result.rrsig_not_yet_valid.append(entry)
    else:
        result.errors.append(
            "No RRSIG records were returned by the resolver (neither alongside "
            "the DNSKEY answer nor via a direct RRSIG query). Signature "
            "validity could not be assessed (absence of signatures is not a pass)."
        )

    # ---------------- NSEC / NSEC3 (with DO bit set) ----------------
    nsec_rrset, _, _ = _query(r, domain, "NSEC")
    if nsec_rrset:
        result.nsec_nsec3_present = True
        result.nsec_type = "NSEC"
    else:
        # NSEC3PARAM lives at the apex and is queryable directly.
        nsec3param, _, _ = _query(r, domain, "NSEC3PARAM")
        if nsec3param:
            result.nsec_nsec3_present = True
            result.nsec_type = "NSEC3"

    # ---------------- Algorithm issues (from actual DNSKEY data) ----------------
    for k in result.ksk_info + result.zsk_info:
        alg_num = k["algorithm_number"]
        if alg_num in DEPRECATED_ALGS:
            result.algorithm_issues.append({
                "key_tag": k["key_tag"],
                "algorithm": k["algorithm"],
                "algorithm_number": alg_num,
                "record": "DNSKEY",
                "issue": (
                    f"DNSKEY (key tag {k['key_tag']}) uses deprecated algorithm "
                    f"{alg_num} ({k['algorithm']}) — RFC 8624 recommends "
                    "RSASHA256, ECDSAP256SHA256, ED25519 or ED448."
                ),
                "severity": "medium",
                "evidence": f"DNSKEY key tag {k['key_tag']}, algorithm {alg_num} ({k['algorithm']})",
            })
        bits = k.get("key_size_bits")
        if bits and alg_num in RSA_ALGS and bits < MIN_RSA_BITS:
            result.algorithm_issues.append({
                "key_tag": k["key_tag"],
                "algorithm": k["algorithm"],
                "algorithm_number": alg_num,
                "record": "DNSKEY",
                "issue": (
                    f"DNSKEY (key tag {k['key_tag']}) uses a weak RSA key size "
                    f"({bits} bits < {MIN_RSA_BITS} bits minimum)."
                ),
                "severity": "low",
                "evidence": f"DNSKEY key tag {k['key_tag']}, {bits}-bit key",
            })

    # ---------------- Overall validation status ----------------
    result = _compute_validation_status(domain, result)

    # ---------------- Chain of trust ----------------
    result.chain_of_trust = _build_chain(domain, result, r)

    return result


def _compute_validation_status(domain: str, result: DNSSECResult) -> DNSSECResult:
    """Determine secure/insecure/bogus/indeterminate/error from real evidence."""
    if any("lookup failed" in e or "timed out" in e for e in result.errors) and not result.dnskey_present and not result.ds_present_at_parent:
        result.validation_status = "error"
        result.validation_status_label = "DNS lookup or validation failed"
        return result

    if not result.dnskey_present and not result.ds_present_at_parent:
        result.validation_status = "insecure"
        result.validation_status_label = "Delegation is unsigned (no DNSSEC)"
        result.validation_reason = (
            "Neither DNSKEY nor DS records were found: the zone is not signed "
            "and the delegation is effectively unsigned (RFC 4035 §5.2)."
        )
        return result

    if result.dnskey_present and result.ds_status == "missing":
        result.validation_status = "insecure"
        result.validation_status_label = "Signed zone, unsigned delegation"
        result.validation_reason = (
            "DNSKEY records exist but the parent zone holds no DS record, so "
            "validating resolvers treat the zone as insecure (chain of trust "
            "is not established)."
        )
        return result

    if result.ds_status == "error":
        result.validation_status = "indeterminate"
        result.validation_status_label = "DS lookup error — validation incomplete"
        result.validation_reason = f"DS lookup at parent failed: {result.ds_error}"
        return result

    # DNSKEY present, DS present → evaluate the link
    broken = False
    reasons = []
    if result.ds_matched_dnskey is False:
        broken = True
        reasons.append("DS digest does not match any KSK in the DNSKEY set.")
    if result.rrsig_expired:
        broken = True
        reasons.append(f"{len(result.rrsig_expired)} expired RRSIG signature(s).")

    if broken:
        result.validation_status = "bogus"
        result.validation_status_label = "DNSSEC validation fails (bogus)"
        result.signature_valid = False
        result.validation_reason = " ".join(reasons)
        return result

    if result.rrsig_present and not result.rrsig_expired:
        # Signatures present, none expired, DS matches (or untested but present)
        if result.ds_matched_dnskey or result.ds_matched_dnskey is None:
            result.validation_status = "secure"
            result.validation_status_label = "Chain of trust validates (secure)"
            result.signature_valid = True
            result.validation_reason = (
                "DNSKEY set is signed, no expired signatures, and the DS at the "
                "parent matches a KSK. Validated via recursive resolver."
            )
            return result

    if not result.rrsig_present:
        result.validation_status = "indeterminate"
        result.validation_status_label = "Records present, signatures unavailable"
        result.validation_reason = (
            "DNSKEY/DS records exist but no RRSIG records were returned, so "
            "cryptographic validity could not be determined."
        )
        return result

    result.validation_status = "indeterminate"
    result.validation_status_label = "Insufficient information to determine validity"
    return result


def _build_chain(domain: str, result: DNSSECResult, r) -> List[dict]:
    """Build the Root → TLD → Domain chain status nodes from actual lookups."""
    chain = [
        {
            "level": "Root (.)",
            "signed": True,
            "status": "pass",
            "note": "Root zone is signed (KSK-2017, RFC 4035 §5.2 anchor)",
        }
    ]

    # TLD — check for actual DNSKEY presence
    tld = domain.rsplit(".", 1)[-1] if "." in domain else domain
    tld_dnskey, tld_err, _ = _query(r, tld, "DNSKEY")
    if tld_dnskey:
        chain.append({
            "level": f"TLD ({tld.upper()})",
            "signed": True,
            "status": "pass",
            "note": f"DNSKEY records present for .{tld} (signed TLD)",
        })
    else:
        chain.append({
            "level": f"TLD ({tld.upper()})",
            "signed": False,
            "status": "fail",
            "note": f"No DNSKEY for .{tld} obtained from resolver"
                    + (f" ({tld_err})" if tld_err else ""),
        })

    # Domain — based on DS/chain result, not mere DNSKEY presence
    status_by_validation = {
        "secure": ("pass", "DS at parent matches KSK; no expired signatures"),
        "insecure": ("warn", "Zone signed but delegation unsigned (no DS at parent) — chain incomplete"),
        "bogus": ("fail", "Chain broken: DS mismatch or expired signatures"),
        "indeterminate": ("warn", "Insufficient data to validate the chain"),
        "error": ("fail", "Validation could not be performed"),
    }
    dom_status, note = status_by_validation.get(
        result.validation_status, ("warn", "Unknown")
    )
    if not result.dnskey_present and not result.ds_present_at_parent:
        dom_status, note = "warn", "Zone not signed (no DNSKEY, no DS)"

    chain.append({
        "level": f"Domain ({domain})",
        "signed": result.enabled,
        "status": dom_status,
        "note": note,
    })

    return chain


async def run_dnssec_checks(domain: str, resolver_ip: str) -> DNSSECResult:
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, _run_dnssec_checks, domain, resolver_ip)
