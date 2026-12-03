import { useState, useRef } from 'react'
import { motion } from 'framer-motion'
import { Search, Shield, ChevronRight, Zap, AlertTriangle, FlaskConical } from 'lucide-react'
import { Button } from '@/components/ui/Button'
import { validateDomain } from '@/lib/validation'
import { cn } from '@/lib/utils'
import { isDemoDomain } from '@/types'

interface ScanFormProps {
  onSubmit: (domain: string, options: { zone_transfer: boolean; dnssec: boolean }) => void
  loading: boolean
}

export function ScanForm({ onSubmit, loading }: ScanFormProps) {
  const [domain, setDomain] = useState('')
  const [consent, setConsent] = useState(false)
  const [zoneTransfer, setZoneTransfer] = useState(true)
  const [dnssec, setDnssec] = useState(true)
  const [fieldError, setFieldError] = useState('')
  const inputRef = useRef<HTMLInputElement>(null)

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    const { ok, error, value } = validateDomain(domain)
    if (!ok) {
      setFieldError(error!)
      inputRef.current?.focus()
      return
    }
    if (!consent) {
      setFieldError('You must confirm authorisation before scanning.')
      return
    }
    setFieldError('')
    onSubmit(value!, { zone_transfer: zoneTransfer, dnssec })
  }

  function handleDemoVulnerable() {
    setDomain('vulnerable.example')
    setConsent(true)
    setFieldError('')
  }

  function handleDemoSafe() {
    setDomain('example.com')
    setConsent(true)
    setFieldError('')
  }

  return (
    <motion.div
      initial={{ opacity: 0, y: 20 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.4 }}
    >
      {/* Demo notice */}
      <div className="mb-6 rounded-xl border border-medium/20 bg-medium/5 p-4 flex flex-col sm:flex-row gap-3 sm:items-center justify-between">
        <div>
          <p className="text-sm font-medium text-medium">Demo mode (fixture data)</p>
          <p className="text-xs text-slate-400 mt-0.5">
            Run a scan using predefined results — clearly labelled as demo data, no live DNS queries.
            For a real audit, enter any domain you are authorised to test (e.g. <span className="font-mono text-slate-300">zonetransfer.me</span>, a documented testable AXFR zone).
          </p>
        </div>
        <div className="flex gap-2 flex-shrink-0">
          <Button size="sm" variant="secondary" onClick={handleDemoVulnerable} type="button">
            <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
            Vulnerable demo
          </Button>
          <Button size="sm" variant="secondary" onClick={handleDemoSafe} type="button">
            <Shield className="h-3.5 w-3.5" aria-hidden="true" />
            Safe demo
          </Button>
        </div>
      </div>

      {isDemoDomain(domain) && (
        <div className="mb-6 rounded-xl border border-medium/30 bg-medium/10 px-4 py-3 flex items-center gap-2" role="note">
          <FlaskConical className="h-4 w-4 text-medium flex-shrink-0" aria-hidden="true" />
          <p className="text-sm text-medium">
            <span className="font-semibold">DEMO MODE —</span> {domain} uses predefined fixture
            data. The results will be stored and displayed as demo data, not as a genuine live audit.
          </p>
        </div>
      )}

      <form onSubmit={handleSubmit} noValidate aria-label="DNS scan form">
        {/* Domain input */}
        <div className="mb-4">
          <label htmlFor="domain-input" className="block text-sm font-medium text-slate-300 mb-1.5">
            Domain to audit
          </label>
          <div className="relative">
            <Search
              className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500 pointer-events-none"
              aria-hidden="true"
            />
            <input
              ref={inputRef}
              id="domain-input"
              type="text"
              inputMode="url"
              autoComplete="off"
              autoCorrect="off"
              autoCapitalize="off"
              spellCheck={false}
              placeholder="e.g. example.com"
              value={domain}
              onChange={(e) => {
                setDomain(e.target.value)
                if (fieldError) setFieldError('')
              }}
              className={cn(
                'input-base pl-10 font-mono text-base',
                fieldError && 'border-critical focus:border-critical focus:ring-critical/20',
              )}
              aria-describedby={fieldError ? 'domain-error' : undefined}
              aria-invalid={!!fieldError}
            />
          </div>
          {fieldError && (
            <p id="domain-error" className="mt-1.5 text-xs text-critical flex items-center gap-1" role="alert">
              <AlertTriangle className="h-3 w-3" aria-hidden="true" />
              {fieldError}
            </p>
          )}
        </div>

        {/* Options */}
        <fieldset className="mb-5">
          <legend className="text-sm font-medium text-slate-300 mb-2">Test modules</legend>
          <div className="flex flex-wrap gap-4">
            <label className="flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={zoneTransfer}
                onChange={(e) => setZoneTransfer(e.target.checked)}
                className="rounded border-slate-600 bg-navy-700 text-cyan accent-cyan"
                aria-label="Zone transfer test"
              />
              <span className="text-sm text-slate-300">Zone Transfer (AXFR)</span>
            </label>
            <label className="flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={dnssec}
                onChange={(e) => setDnssec(e.target.checked)}
                className="rounded border-slate-600 bg-navy-700 text-cyan accent-cyan"
                aria-label="DNSSEC validation"
              />
              <span className="text-sm text-slate-300">DNSSEC Validation</span>
            </label>
          </div>
        </fieldset>

        {/* Consent */}
        <label className="flex items-start gap-3 p-4 rounded-xl border border-[var(--border)] bg-navy-800 cursor-pointer mb-6 select-none group">
          <input
            type="checkbox"
            checked={consent}
            onChange={(e) => setConsent(e.target.checked)}
            className="mt-0.5 rounded border-slate-600 bg-navy-700 text-cyan accent-cyan flex-shrink-0"
            aria-label="Authorisation confirmation"
            required
          />
          <span className="text-sm text-slate-300 leading-relaxed">
            <span className="text-slate-100 font-medium">I confirm</span> that I own this domain or have
            explicit written permission to perform security testing against it. I understand that
            DNS auditing should only be performed on authorised targets.
          </span>
        </label>

        <Button
          type="submit"
          size="lg"
          loading={loading}
          disabled={!domain.trim() || !consent}
          className="w-full"
        >
          <Zap className="h-4 w-4" aria-hidden="true" />
          {loading ? 'Scanning…' : 'Start Audit'}
          {!loading && <ChevronRight className="h-4 w-4 ml-auto" aria-hidden="true" />}
        </Button>
      </form>
    </motion.div>
  )
}
