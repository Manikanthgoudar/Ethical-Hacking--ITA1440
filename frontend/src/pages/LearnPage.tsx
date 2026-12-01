import { useState } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { ChevronDown, BookOpen, ExternalLink } from 'lucide-react'
import { cn } from '@/lib/utils'

interface Topic {
  id: string
  title: string
  summary: string
  body: string[]
  rfc: { label: string; url: string }[]
}

const TOPICS: Topic[] = [
  {
    id: 'axfr',
    title: 'Zone Transfer (AXFR)',
    summary: 'How open zone transfers leak your entire DNS zone to anyone.',
    body: [
      'A zone transfer (AXFR, defined in RFC 5936) is the mechanism by which a primary nameserver replicates the full contents of a zone file to a secondary nameserver over TCP. The secondary sends an AXFR query and the primary responds with every record in the zone.',
      'This is essential for DNS redundancy, but when a nameserver answers AXFR queries from any requester, it hands the complete internal topology to an attacker: every hostname, internal IP address, mail server, and service record. This reconnaissance data is often the first step in a targeted attack.',
      'The fix is simple: configure allow-transfer ACLs so that only trusted secondary servers can request transfers, and use TSIG (RFC 2845) to cryptographically authenticate transfer requests.',
    ],
    rfc: [
      { label: 'RFC 5936 — DNS Zone Transfer Protocol', url: 'https://datatracker.ietf.org/doc/html/rfc5936' },
      { label: 'RFC 2845 — Secret Key Transaction Authentication (TSIG)', url: 'https://datatracker.ietf.org/doc/html/rfc2845' },
    ],
  },
  {
    id: 'dnssec',
    title: 'DNSSEC',
    summary: 'What DNSSEC is, and why its absence enables spoofing.',
    body: [
      'DNSSEC (DNS Security Extensions, RFCs 4033–4035, BCP 237/RFC 9364) adds cryptographic signatures to DNS data. Each zone is signed with a Zone Signing Key (ZSK); the public half is published as a DNSKEY record. A Key Signing Key (KSK) signs the DNSKEY set. The parent zone publishes a DS (Delegation Signer) record that is a hash of the child\'s KSK, creating a chain of trust from the DNS root down to your domain.',
      'With DNSSEC, a validating resolver can verify that a response genuinely came from the zone owner and was not tampered with in transit. Without it, an on-path attacker can forge responses (spoofing) or poison resolver caches, redirecting users to malicious servers.',
      'A partially-configured DNSSEC is worse than none: if the DS at the parent does not match the DNSKEY at the child (or if signatures have expired), validating resolvers return SERVFAIL and the domain becomes unreachable for DNSSEC-enabled clients — a self-inflicted denial of service.',
    ],
    rfc: [
      { label: 'RFC 4033 — DNSSEC Introduction', url: 'https://datatracker.ietf.org/doc/html/rfc4033' },
      { label: 'RFC 4034 — Resource Records', url: 'https://datatracker.ietf.org/doc/html/rfc4034' },
      { label: 'RFC 4035 — Protocol Modifications', url: 'https://datatracker.ietf.org/doc/html/rfc4035' },
      { label: 'RFC 9364 — BCP 237', url: 'https://datatracker.ietf.org/doc/html/rfc9364' },
    ],
  },
  {
    id: 'chain',
    title: 'Chain of Trust',
    summary: 'Root → TLD → Domain: how validation actually walks the hierarchy.',
    body: [
      'The DNSSEC chain of trust starts at the root zone, whose public KSK is universally known and compiled into every validating resolver. The root signs the .com TLD\'s DNSKEY set via a DS record; the TLD in turn signs your domain\'s DNSKEY set.',
      'When a resolver receives a signed response for yourdomain.com, it fetches the DNSKEY, then the DS from the .com zone, verifies the hash matches a KSK, and repeats upward until it reaches the root. Every link must hold, otherwise validation fails and the response is discarded.',
      'DNSGuard visualises this chain (Root → TLD → Domain) with pass/warn/fail nodes so you can see exactly where a broken configuration sits.',
    ],
    rfc: [
      { label: 'RFC 4035 §5 — Chain of Trust', url: 'https://datatracker.ietf.org/doc/html/rfc4035#section-5' },
    ],
  },
  {
    id: 'spoofing',
    title: 'DNS Spoofing & Cache Poisoning',
    summary: 'The attacks DNSSEC exists to stop.',
    body: [
      'DNS spoofing (also called cache poisoning, the most famous variant being the Kaminsky attack, 2008) works by racing the legitimate response: an attacker floods a resolver with forged replies hoping to land one before the authentic server responds. If the forged reply wins, the resolver caches it and serves the malicious address to every client until the TTL expires.',
      'Attackers use this to redirect banking, email (MX), and login traffic. Because DNS runs over UDP without authentication, plain DNS offers no built-in defence.',
      'Mitigations: DNSSEC signing and validation ( cryptographic proof of origin), long source-port randomisation, 0x20 encoding, and short TTLs on critical records to limit poisoning lifetime.',
    ],
    rfc: [
      { label: 'RFC 4033 §9 — Threat Model', url: 'https://datatracker.ietf.org/doc/html/rfc4033#section-9' },
    ],
  },
]

export function LearnPage() {
  const [open, setOpen] = useState<string | null>(TOPICS[0].id)

  return (
    <div className="mx-auto max-w-3xl px-4 py-12">
      <div className="text-center mb-12">
        <BookOpen className="h-10 w-10 text-cyan mx-auto mb-4" aria-hidden="true" />
        <h1 className="text-3xl font-bold text-slate-100">Learn DNS Security</h1>
        <p className="text-slate-400 mt-2">Plain-language explainers for the concepts DNSGuard tests, with primary RFC references.</p>
      </div>

      <div className="space-y-3">
        {TOPICS.map((t) => (
          <div key={t.id} className="card overflow-hidden">
            <button
              className="w-full flex items-center justify-between gap-4 p-5 text-left hover:bg-navy-700/30 transition-colors"
              onClick={() => setOpen(open === t.id ? null : t.id)}
              aria-expanded={open === t.id}
              aria-controls={`topic-${t.id}`}
            >
              <div>
                <h2 className="text-base font-semibold text-slate-100">{t.title}</h2>
                <p className="text-sm text-slate-400 mt-0.5">{t.summary}</p>
              </div>
              <ChevronDown
                className={cn(
                  'h-4 w-4 text-slate-500 flex-shrink-0 transition-transform duration-200',
                  open === t.id && 'rotate-180',
                )}
                aria-hidden="true"
              />
            </button>
            <AnimatePresence initial={false}>
              {open === t.id && (
                <motion.div
                  id={`topic-${t.id}`}
                  initial={{ height: 0, opacity: 0 }}
                  animate={{ height: 'auto', opacity: 1 }}
                  exit={{ height: 0, opacity: 0 }}
                  transition={{ duration: 0.25 }}
                  className="overflow-hidden"
                >
                  <div className="border-t border-[var(--border)] px-5 py-5 space-y-3">
                    {t.body.map((p, i) => (
                      <p key={i} className="text-sm text-slate-300 leading-relaxed">{p}</p>
                    ))}
                    <div className="pt-2">
                      <p className="text-xs font-semibold uppercase tracking-wide text-slate-500 mb-1.5">
                        References
                      </p>
                      <ul className="space-y-1" role="list">
                        {t.rfc.map((r) => (
                          <li key={r.url}>
                            <a
                              href={r.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="text-xs text-cyan hover:underline inline-flex items-center gap-1"
                            >
                              {r.label}
                              <ExternalLink className="h-3 w-3" aria-hidden="true" />
                            </a>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        ))}
      </div>
    </div>
  )
}
