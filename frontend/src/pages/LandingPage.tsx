import { Link } from 'react-router-dom'
import { motion } from 'framer-motion'
import {
  Shield, Zap, FileSearch, Server, Lock, TrendingUp,
  AlertTriangle, CheckCircle2, ChevronRight, Globe,
} from 'lucide-react'
import { Button } from '@/components/ui/Button'

const FEATURES = [
  {
    icon: Server,
    title: 'NS Discovery',
    desc: 'Discovers all authoritative nameservers with IPv4/IPv6 addresses and response-time measurements.',
  },
  {
    icon: AlertTriangle,
    title: 'Zone Transfer (AXFR)',
    desc: 'Attempts AXFR against every server and immediately flags any that expose the full zone.',
  },
  {
    icon: Shield,
    title: 'DNSSEC Validation',
    desc: 'Validates DNSKEY, DS and RRSIG records and traces the Root → TLD → Domain chain of trust.',
  },
  {
    icon: TrendingUp,
    title: 'Risk Scoring',
    desc: 'Scores every finding Critical / High / Medium / Low and computes an overall security grade (A–F).',
  },
  {
    icon: FileSearch,
    title: 'PDF & JSON Reports',
    desc: 'Download a professional audit report (PDF) or a machine-readable schema (JSON) for each scan.',
  },
  {
    icon: Globe,
    title: 'Scan History',
    desc: 'Store and compare scans over time with a score trend chart and side-by-side diff.',
  },
]

const STEPS = [
  { n: '01', title: 'Submit domain', desc: 'Enter a domain and confirm you have permission to test it.' },
  { n: '02', title: 'Enumerate nameservers', desc: 'All NS records are resolved and each IP is probed.' },
  { n: '03', title: 'Test AXFR & DNSSEC', desc: 'Zone transfers are attempted; DNSSEC chain is validated.' },
  { n: '04', title: 'Score risk', desc: 'Each misconfiguration is weighted and an overall grade assigned.' },
  { n: '05', title: 'Report fixes', desc: 'Findings include remediation commands and RFC references.' },
]

const SEVERITY_EXPLAINERS = [
  { sev: 'Critical', color: '#EF4444', eg: 'Open zone transfer (AXFR)' },
  { sev: 'High', color: '#F97316', eg: 'Broken DNSSEC chain / expired RRSIG' },
  { sev: 'Medium', color: '#EAB308', eg: 'DNSSEC not enabled / same-subnet nameservers' },
  { sev: 'Low', color: '#3B82F6', eg: 'Deprecated algorithm / single nameserver' },
]

function PipelineAnimation() {
  const nodes = ['NS Discovery', 'AXFR Test', 'DNSSEC Check', 'Risk Score', 'Report']
  return (
    <div className="flex flex-wrap justify-center items-center gap-2 my-8" aria-label="Audit pipeline">
      {nodes.map((n, i) => (
        <motion.div
          key={n}
          initial={{ opacity: 0, scale: 0.8 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ delay: i * 0.15 }}
          className="flex items-center gap-2"
        >
          <div className="rounded-xl border border-cyan/30 bg-cyan/5 px-4 py-2.5 text-sm font-medium text-cyan">
            {n}
          </div>
          {i < nodes.length - 1 && (
            <ChevronRight className="h-4 w-4 text-slate-600 flex-shrink-0" aria-hidden="true" />
          )}
        </motion.div>
      ))}
    </div>
  )
}

export function LandingPage() {
  return (
    <div className="overflow-hidden">
      {/* Hero */}
      <section className="relative px-4 py-24 text-center bg-gradient-brand">
        <div
          className="absolute inset-0 opacity-30"
          style={{
            backgroundImage:
              'radial-gradient(ellipse at 50% 0%, rgba(34,211,238,0.15) 0%, transparent 70%)',
          }}
          aria-hidden="true"
        />
        <motion.div
          initial={{ opacity: 0, y: 30 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.5 }}
          className="relative mx-auto max-w-3xl"
        >
          <div className="inline-flex items-center gap-2 rounded-full border border-cyan/20 bg-cyan/10 px-4 py-1.5 text-xs font-medium text-cyan mb-6">
            <Lock className="h-3 w-3" aria-hidden="true" />
            Ethical Hacking — ITA1440
          </div>
          <h1 className="text-4xl md:text-6xl font-bold text-slate-100 leading-tight mb-5">
            Find DNS misconfigurations
            <span className="block text-cyan">before attackers do.</span>
          </h1>
          <p className="text-lg text-slate-400 max-w-xl mx-auto mb-8">
            DNSGuard automates zone-transfer exposure testing and DNSSEC validation, then scores every
            finding and delivers a full audit report in seconds.
          </p>
          <div className="flex flex-wrap gap-3 justify-center">
            <Link to="/scan">
              <Button size="lg" className="shadow-glow-cyan">
                <Zap className="h-4 w-4" aria-hidden="true" />
                Start an Audit
              </Button>
            </Link>
            <Link to="/learn">
              <Button size="lg" variant="outline">
                Learn how it works
              </Button>
            </Link>
          </div>
        </motion.div>
        <PipelineAnimation />
      </section>

      {/* Features */}
      <section className="px-4 py-20 mx-auto max-w-6xl" aria-labelledby="features-heading">
        <h2 id="features-heading" className="text-2xl font-bold text-slate-100 text-center mb-12">
          Everything you need to audit DNS security
        </h2>
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-5">
          {FEATURES.map(({ icon: Icon, title, desc }, i) => (
            <motion.div
              key={title}
              initial={{ opacity: 0, y: 20 }}
              whileInView={{ opacity: 1, y: 0 }}
              viewport={{ once: true }}
              transition={{ delay: i * 0.08 }}
              className="card p-6 hover:border-cyan/30 transition-colors"
            >
              <div className="rounded-lg bg-cyan/10 p-2.5 w-fit mb-4">
                <Icon className="h-5 w-5 text-cyan" aria-hidden="true" />
              </div>
              <h3 className="text-base font-semibold text-slate-100 mb-2">{title}</h3>
              <p className="text-sm text-slate-400 leading-relaxed">{desc}</p>
            </motion.div>
          ))}
        </div>
      </section>

      {/* How it works */}
      <section className="bg-navy-800/50 border-y border-[var(--border)] px-4 py-20" aria-labelledby="howitworks-heading">
        <div className="mx-auto max-w-4xl">
          <h2 id="howitworks-heading" className="text-2xl font-bold text-slate-100 text-center mb-12">
            How it works
          </h2>
          <ol className="space-y-4" role="list">
            {STEPS.map(({ n, title, desc }) => (
              <li key={n} className="flex gap-4">
                <span className="text-2xl font-mono font-bold text-cyan/30 w-10 flex-shrink-0 leading-none mt-0.5">
                  {n}
                </span>
                <div>
                  <h3 className="text-base font-semibold text-slate-100">{title}</h3>
                  <p className="text-sm text-slate-400 mt-0.5">{desc}</p>
                </div>
              </li>
            ))}
          </ol>
        </div>
      </section>

      {/* Severity explainer */}
      <section className="px-4 py-20 mx-auto max-w-6xl" aria-labelledby="severity-heading">
        <h2 id="severity-heading" className="text-2xl font-bold text-slate-100 text-center mb-12">
          Severity levels
        </h2>
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-4">
          {SEVERITY_EXPLAINERS.map(({ sev, color, eg }) => (
            <div
              key={sev}
              className="card p-5 border-l-4"
              style={{ borderLeftColor: color }}
            >
              <p className="text-base font-bold" style={{ color }}>{sev}</p>
              <p className="text-xs text-slate-400 mt-1">{eg}</p>
            </div>
          ))}
        </div>
      </section>

      {/* CTA */}
      <section className="bg-gradient-brand border-t border-[var(--border)] text-center px-4 py-20">
        <h2 className="text-3xl font-bold text-slate-100 mb-4">Ready to audit your DNS?</h2>
        <p className="text-slate-400 mb-8 max-w-md mx-auto">
          Get a complete security report in under a minute. Only scan domains you own or have permission to test.
        </p>
        <Link to="/scan">
          <Button size="lg" className="shadow-glow-cyan">
            <Shield className="h-4 w-4" aria-hidden="true" />
            Run a Free Audit
          </Button>
        </Link>
      </section>
    </div>
  )
}
