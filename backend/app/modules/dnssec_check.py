"""
DNSSEC Validation Module
------------------------
Checks DNSKEY, DS (parent) and RRSIG records, validating the chain of trust.
"""
import asyncio
import datetime
import ipaddress
from dataclasses import dataclass, field
from typing import List, Optional

import dns.resolver
import dns.dnssec
import dns.name
import dns.rdatatype
import dns.exception


# Deprecated/legacy algorithms (per RFC 6840 / RFC 8624)
# 5=RSASHA1, 7=NULL, 10=RSASHA1-NSEC3-SHA1
DEPRECATED_ALGS = {5, 7, 10}
GOOD_ALGS = {8: "RSASHA256", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448"}


@dataclass
class DNSSECResult:
    enabled: bool = False
    dnskey_present: bool = False
    ds_present_at_parent: bool = False
    chain_of_trust: List[dict] = field(default_factory=list)
    ksk_info: List[dict] = field(default_factory=list)
    zsk_info: List[dict] = field(default_factory=list)
    rrsig_expired: List[dict] = field(default_factory=list)
    rrsig_not_yet_valid: List[dict] = field(default_factory=list)
    signature_valid: bool = False
    algorithm_issues: List[dict] = field(default_factory=list)
    nsec_nsec3_present: bool = False
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "enabled": self.enabled,
            "dnskey_present": self.dnskey_present,
            "ds_present_at_parent": self.ds_present_at_parent,
            "chain_of_trust": self.chain_of_trust,
            "ksk_info": self.ksk_info,
            "zsk_info": self.zsk_info,
            "rrsig_expired": self.rrsig_expired,
            "rrsig_not_yet_valid": self.rrsig_not_yet_valid,
            "signature_valid": self.signature_valid,
            "algorithm_issues": self.algorithm_issues,
            "nsec_nsec3_present": self.nsec_nsec3_present,
            "errors": self.errors,
        }


def _make_resolver(resolver_ip: str) -> dns.resolver.Resolver:
    r = dns.resolver.Resolver(configure=False)
    r.nameservers = [resolver_ip]
    r.timeout = 5.0
    r.lifetime = 8.0
    return r


def _dnskey_algorithm_name(alg: int) -> str:
    try:
        return dns.dnssec.algorithm_to_text(alg)
    except Exception:
        return f"Algorithm {alg}"


def _run_dnssec_checks(domain: str, resolver_ip: str) -> DNSSECResult:
    result = DNSSECResult()
    r = _make_resolver(resolver_ip)
    domain_name = dns.name.from_text(domain)

    # ---- DNSKEY ----
    dnskey_rrset = None
    try:
        answer = r.resolve(domain, "DNSKEY")
        dnskey_rrset = answer.rrset
        result.dnskey_present = True
        result.enabled = True
    except dns.resolver.NoAnswer:
        result.errors.append("No DNSKEY records found for the domain.")
    except dns.exception.Timeout:
        result.errors.append("DNSKEY lookup timed out.")
    except Exception as exc:
        result.errors.append(f"DNSKEY lookup failed: {exc}")

    # Split KSK (flag 257) vs ZSK (flag 256)
    if dnskey_rrset:
        for rdata in dnskey_rrset:
            info = {
                "algorithm": _dnskey_algorithm_name(rdata.algorithm),
                "algorithm_number": rdata.algorithm,
                "key_tag": dns.dnssec.key_id(rdata),
                "key_size_bits": rdata.key.__len__() * 8 if hasattr(rdata, "key") and rdata.key else None,
                "flags": rdata.flags,
                "type": "KSK" if rdata.flags & 0x0001 else "ZSK",
            }
            if info["type"] == "KSK":
                result.ksk_info.append(info)
            else:
                result.zsk_info.append(info)

    # ---- DS at parent ----
    parent_ds_rrset = None
    try:
        answer = r.resolve(domain, "DS")
        parent_ds_rrset = answer.rrset
        result.ds_present_at_parent = True
    except dns.resolver.NoAnswer:
        pass  # handled below
    except Exception as exc:
        result.errors.append(f"DS lookup failed: {exc}")

    # ---- DNSKEY vs DS digest validation ----
    if dnskey_rrset and parent_ds_rrset:
        try:
            dns.dnssec.validate(
                dnskey_rrset, parent_ds_rrset, None
            )
            result.signature_valid = True
        except Exception as exc:
            result.signature_valid = False
            result.errors.append(f"DS/DNSKEY mismatch: {exc}")

    # ---- RRSIG validation and expiry ----
    try:
        answer = r.resolve(domain, "RRSIG", raise_on_no_answer=False)
        if answer.rrset:
            import time as _time
            now_ts = int(_time.time())
            for rdata in answer.rrset:
                # dnspython RRSIG: expiration and inception are POSIX timestamps (int)
                exp_ts = int(rdata.expiration)
                inc_ts = int(rdata.inception)
                exp_str = datetime.datetime.fromtimestamp(exp_ts, tz=datetime.timezone.utc).isoformat()
                inc_str = datetime.datetime.fromtimestamp(inc_ts, tz=datetime.timezone.utc).isoformat()
                if now_ts > exp_ts:
                    result.rrsig_expired.append({
                        "key_tag": rdata.key_tag,
                        "expiration": exp_str,
                        "type_covered": dns.rdatatype.to_text(rdata.type_covered),
                    })
                elif now_ts < inc_ts:
                    result.rrsig_not_yet_valid.append({
                        "key_tag": rdata.key_tag,
                        "inception": inc_str,
                        "type_covered": dns.rdatatype.to_text(rdata.type_covered),
                    })
        else:
            result.errors.append("No RRSIG records returned.")
    except dns.exception.Timeout:
        result.errors.append("RRSIG lookup timed out.")
    except Exception as exc:
        result.errors.append(f"RRSIG lookup failed: {exc}")

    # ---- NSEC/NSEC3 presence ----
    try:
        r.resolve(domain, "NSEC", raise_on_no_answer=False)
        result.nsec_nsec3_present = True
    except dns.resolver.NXDOMAIN:
        pass
    except Exception:
        pass
    if not result.nsec_nsec3_present:
        try:
            r.resolve(domain, "NSEC3", raise_on_no_answer=False)
            result.nsec_nsec3_present = True
        except Exception:
            pass

    # ---- Algorithm issues ----
    all_keys = result.ksk_info + result.zsk_info
    for k in all_keys:
        alg_num = k["algorithm_number"]
        if alg_num in DEPRECATED_ALGS:
            result.algorithm_issues.append({
                "key_tag": k["key_tag"],
                "algorithm": k["algorithm"],
                "issue": "Deprecated algorithm — replace with RSASHA256, ECDSAP256SHA256 or ED25519 (RFC 8624)",
                "severity": "medium",
            })
        if k.get("key_size_bits") and alg_num in (5, 7, 8, 10) and k["key_size_bits"] < 1024:
            result.algorithm_issues.append({
                "key_tag": k["key_tag"],
                "algorithm": k["algorithm"],
                "issue": f"Weak key size ({k['key_size_bits']} bits < 1024 bits minimum)",
                "severity": "low",
            })

    # ---- Chain of trust visualisation ----
    result.chain_of_trust = _build_chain(domain, result, r)

    return result


def _build_chain(domain: str, result: DNSSECResult, r) -> List[dict]:
    """Build the Root → TLD → Domain chain status nodes."""
    chain = [
        {
            "level": "Root (.)",
            "signed": True,
            "status": "pass",
            "note": "Root zone is signed (KSK-2017)",
        }
    ]

    # TLD
    tld = domain.rsplit(".", 1)[-1] if "." in domain else domain
    tld_signed = False
    try:
        r.resolve(tld, "DNSKEY")
        tld_signed = True
    except Exception:
        pass
    chain.append(
        {
            "level": f"TLD ({tld.upper()})",
            "signed": tld_signed,
            "status": "pass" if tld_signed else "fail",
            "note": "TLD DNSKEY present" if tld_signed else "TLD not signed",
        }
    )

    # Domain
    if result.enabled and result.ds_present_at_parent and result.signature_valid:
        dom_status = "pass"
    elif result.enabled and not result.ds_present_at_parent:
        dom_status = "warn"
    elif result.enabled and not result.signature_valid:
        dom_status = "fail"
    else:
        dom_status = "fail"

    chain.append(
        {
            "level": f"Domain ({domain})",
            "signed": result.enabled,
            "status": dom_status,
            "note": {
                "pass": "Signed with valid DS/DNSKEY chain",
                "warn": "Signed but no DS at parent — chain incomplete (unsigned delegation)",
                "fail": "Not signed / broken chain",
            }[dom_status],
        }
    )

    return chain


async def run_dnssec_checks(domain: str, resolver_ip: str) -> DNSSECResult:
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, _run_dnssec_checks, domain, resolver_ip)
