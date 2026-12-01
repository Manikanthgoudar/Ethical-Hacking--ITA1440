import { ExternalLink, Shield, User, BookOpen, Server } from 'lucide-react'

const REFS = [
  { label: 'RFC 1035 – Domain names: Implementation and specification', url: 'https://datatracker.ietf.org/doc/html/rfc1035' },
  { label: 'RFC 4033 – DNS Security Extensions (Introduction)', url: 'https://datatracker.ietf.org/doc/html/rfc4033' },
  { label: 'RFC 4034 – DNS Security Extensions (Resource Records)', url: 'https://datatracker.ietf.org/doc/html/rfc4034' },
  { label: 'RFC 4035 – DNS Security Extensions (Protocol Modifications)', url: 'https://datatracker.ietf.org/doc/html/rfc4035' },
  { label: 'RFC 5936 – DNS Zone Transfer Protocol (AXFR)', url: 'https://datatracker.ietf.org/doc/html/rfc5936' },
  { label: 'RFC 9364 – DNS Security Extensions (BCP 237)', url: 'https://datatracker.ietf.org/doc/html/rfc9364' },
  { label: 'RFC 2845 – Secret Key Transaction Authentication (TSIG)', url: 'https://datatracker.ietf.org/doc/html/rfc2845' },
  { label: 'RFC 8624 – DNSSEC Cryptographic Algorithm Implementation', url: 'https://datatracker.ietf.org/doc/html/rfc8624' },
  { label: 'RFC 6781 – DNSSEC Operational Practices', url: 'https://datatracker.ietf.org/doc/html/rfc6781' },
  { label: 'RFC 7583 – DNSSEC Key Rollover Timing', url: 'https://datatracker.ietf.org/doc/html/rfc7583' },
  { label: 'RFC 5155 – DNS Security (NSEC3)', url: 'https://datatracker.ietf.org/doc/html/rfc5155' },
  { label: 'RFC 2182 – Selection and Operation of Secondary DNS Servers', url: 'https://datatracker.ietf.org/doc/html/rfc2182' },
  { label: 'dnspython – Python DNS toolkit', url: 'https://www.dnspython.org' },
  { label: 'zonetransfer.me – Intentionally testable AXFR zone (DigiNinja)', url: 'https://digi.ninja/projects/zonetransferme.php' },
]

const ARCH_NODES = [
  { label: 'Audit Console (Web UI)' },
  { label: 'FastAPI REST / SSE' },
  { label: 'NS Discovery' },
  { label: 'Zone Transfer (AXFR)' },
  { label: 'DNSSEC Check' },
  { label: 'Risk Scorer' },
  { label: 'Findings Store (SQLite)' },
  { label: 'Report Export (PDF / JSON)' },
]

export function AboutPage() {
  return (
    <div className="mx-auto max-w-3xl px-4 py-12 space-y-12">
      {/* Header */}
      <section className="text-center">
        <Shield className="h-10 w-10 text-cyan mx-auto mb-4" aria-hidden="true" />
        <h1 className="text-3xl font-bold text-slate-100">About DNSGuard</h1>
        <p className="text-slate-400 mt-2 max-w-xl mx-auto">
          An automated DNS security auditing tool built for the Ethical Hacking course (ITA1440).
        </p>
      </section>

      {/* Project objectives */}
      <section aria-labelledby="objectives-heading">
        <h2 id="objectives-heading" className="text-xl font-bold text-slate-100 mb-4">Project Objectives</h2>
        <div className="card p-5 space-y-3 text-sm text-slate-300 leading-relaxed">
          <p>
            DNS misconfigurations are a leading cause of data exposure and service outages. Open zone
            transfers reveal every hostname and IP in an organisation. Missing or broken DNSSEC leaves
            users vulnerable to cache-poisoning attacks that redirect legitimate traffic to attacker-controlled servers.
          </p>
          <p>
            DNSGuard automates the checks that a security professional would perform manually, delivering
            a structured audit with severity ratings and actionable remediation guidance in under a
            minute. The goal is to make routine DNS security hygiene accessible to administrators, pentesters and students.
          </p>
        </div>
      </section>

      {/* Architecture */}
      <section aria-labelledby="arch-heading">
        <h2 id="arch-heading" className="text-xl font-bold text-slate-100 mb-4">Architecture</h2>
        <div className="card p-5">
          <div className="flex flex-wrap gap-2 items-center justify-center mb-4" aria-label="Architecture pipeline">
            {ARCH_NODES.map((n, i) => (
              <span key={n.label} className="flex items-center gap-1.5">
                <span className="rounded-lg border border-cyan/20 bg-cyan/5 px-3 py-1.5 text-xs font-medium text-cyan">
                  {n.label}
                </span>
                {i < ARCH_NODES.length - 1 && (
                  <span className="text-slate-600 text-xs" aria-hidden="true">→</span>
                )}
              </span>
            ))}
          </div>
          <ul className="text-sm text-slate-400 space-y-1.5 mt-4" role="list">
            <li>• <span className="text-slate-300 font-medium">Frontend:</span> React + TypeScript + Vite, Tailwind CSS, shadcn/ui primitives, Recharts, Framer Motion</li>
            <li>• <span className="text-slate-300 font-medium">Backend:</span> Python 3.11, FastAPI, dnspython, Server-Sent Events (SSE) for live progress</li>
            <li>• <span className="text-slate-300 font-medium">Database:</span> SQLite via async SQLAlchemy (scan history and findings)</li>
            <li>• <span className="text-slate-300 font-medium">Reports:</span> ReportLab (PDF), structured JSON schema</li>
            <li>• <span className="text-slate-300 font-medium">Deployment:</span> Docker Compose (frontend → nginx, backend → uvicorn)</li>
          </ul>
        </div>
      </section>

      {/* Team */}
      <section aria-labelledby="team-heading">
        <h2 id="team-heading" className="text-xl font-bold text-slate-100 mb-4">Team & Guide</h2>
        <div className="grid sm:grid-cols-2 gap-4">
          <div className="card p-5 flex items-start gap-3">
            <User className="h-5 w-5 text-cyan mt-0.5 flex-shrink-0" aria-hidden="true" />
            <div>
              <p className="text-sm font-semibold text-slate-100">Manikanth Goudar</p>
              <p className="text-xs text-slate-400 mt-0.5">Student — 192311300</p>
              <p className="text-xs text-slate-500 mt-1">Presented by</p>
            </div>
          </div>
          <div className="card p-5 flex items-start gap-3">
            <BookOpen className="h-5 w-5 text-cyan mt-0.5 flex-shrink-0" aria-hidden="true" />
            <div>
              <p className="text-sm font-semibold text-slate-100">Dr. Mayuranathan M</p>
              <p className="text-xs text-slate-400 mt-0.5">Faculty Guide</p>
              <p className="text-xs text-slate-500 mt-1">Ethical Hacking — ITA1440</p>
            </div>
          </div>
        </div>
      </section>

      {/* Disclaimer */}
      <section aria-labelledby="disclaimer-heading">
        <h2 id="disclaimer-heading" className="text-xl font-bold text-slate-100 mb-4">Ethical Use & Disclaimer</h2>
        <div className="card p-5 border-medium/30">
          <p className="text-sm text-slate-300 leading-relaxed">
            DNSGuard performs only non-intrusive DNS queries: NS lookups, A/AAAA resolution, AXFR
            attempts, and DNSKEY/DS/RRSIG queries. No exploitation, brute force or intrusive testing
            is performed. The tool includes a mandatory authorisation checkbox and rate limiting.
            Scan results are point-in-time and may not reflect current live configuration. This tool
            should only be used on domains you own or have explicit written permission to test.
          </p>
        </div>
      </section>

      {/* References */}
      <section aria-labelledby="refs-heading">
        <h2 id="refs-heading" className="text-xl font-bold text-slate-100 mb-4">References</h2>
        <div className="card p-5">
          <ul className="space-y-2" role="list">
            {REFS.map((r) => (
              <li key={r.url}>
                <a
                  href={r.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-sm text-cyan hover:underline inline-flex items-center gap-1"
                >
                  {r.label}
                  <ExternalLink className="h-3 w-3 flex-shrink-0" aria-hidden="true" />
                </a>
              </li>
            ))}
          </ul>
        </div>
      </section>
    </div>
  )
}
