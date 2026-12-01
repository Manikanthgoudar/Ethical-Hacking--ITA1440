import { Shield } from 'lucide-react'

export function Footer() {
  return (
    <footer className="border-t border-[var(--border)] bg-navy-900 mt-auto">
      <div className="mx-auto max-w-7xl px-4 py-8">
        <div className="flex flex-col md:flex-row items-start md:items-center justify-between gap-4">
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-cyan" aria-hidden="true" />
            <span className="text-sm font-semibold text-slate-300">
              DNS<span className="text-cyan">Guard</span>
            </span>
          </div>
          <div className="text-xs text-slate-500 space-y-1 md:text-right">
            <p>
              <span className="text-slate-400 font-medium">Academic Project — Ethical Hacking (ITA1440)</span>
            </p>
            <p>Presented by <span className="text-slate-300">Manikanth Goudar (192311300)</span></p>
            <p>Guided by <span className="text-slate-300">Dr. Mayuranathan M</span></p>
          </div>
        </div>
        <div className="mt-6 pt-4 border-t border-[var(--border)] flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-600">
          {[
            ['RFC 1035', 'https://datatracker.ietf.org/doc/html/rfc1035'],
            ['RFC 4033', 'https://datatracker.ietf.org/doc/html/rfc4033'],
            ['RFC 5936 (AXFR)', 'https://datatracker.ietf.org/doc/html/rfc5936'],
            ['RFC 9364', 'https://datatracker.ietf.org/doc/html/rfc9364'],
            ['dnspython', 'https://www.dnspython.org'],
          ].map(([label, url]) => (
            <a
              key={url}
              href={url}
              target="_blank"
              rel="noopener noreferrer"
              className="hover:text-cyan transition-colors"
            >
              {label}
            </a>
          ))}
          <span className="ml-auto text-slate-700">
            For educational and authorised testing only.
          </span>
        </div>
      </div>
    </footer>
  )
}
