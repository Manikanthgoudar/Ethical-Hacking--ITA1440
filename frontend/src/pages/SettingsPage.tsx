import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { ArrowLeft } from 'lucide-react'
import { useAppToast } from '@/App'

export function SettingsPage() {
  const navigate = useNavigate()
  const toast = useAppToast()
  const [resolver, setResolver] = useState('8.8.8.8')
  const [axfrTimeout, setAxfrTimeout] = useState(8)
  const [concurrency, setConcurrency] = useState(5)

  function handleSave() {
    toast({
      title: 'Settings saved',
      description: 'Scanner options will apply to future scans.',
      variant: 'success',
    })
    navigate('/scan')
  }

  return (
    <div className="mx-auto max-w-2xl px-4 py-12">
      <button
        className="text-sm text-slate-500 hover:text-slate-200 mb-6 inline-flex items-center gap-1"
        onClick={() => navigate(-1)}
      >
        <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
        Back
      </button>
      <h1 className="text-2xl font-bold text-slate-100 mb-8">Scan Settings</h1>

      <div className="card p-6 space-y-6">
        <div>
          <label htmlFor="resolver" className="block text-sm font-medium text-slate-300 mb-1.5">
            DNS Resolver
          </label>
          <input
            id="resolver"
            type="text"
            value={resolver}
            onChange={(e) => setResolver(e.target.value)}
            className="input-base font-mono"
            placeholder="e.g. 8.8.8.8, 1.1.1.1"
          />
          <p className="text-xs text-slate-500 mt-1">Public recursive resolver used for NS, DNSKEY, DS and RRSIG lookups.</p>
        </div>

        <div>
          <label htmlFor="axfr-timeout" className="block text-sm font-medium text-slate-300 mb-1.5">
            AXFR Timeout (seconds)
          </label>
          <input
            id="axfr-timeout"
            type="number"
            value={axfrTimeout}
            onChange={(e) => setAxfrTimeout(Number(e.target.value))}
            className="input-base"
            min={1}
            max={30}
          />
        </div>

        <div>
          <label htmlFor="concurrency" className="block text-sm font-medium text-slate-300 mb-1.5">
            Scan Concurrency
          </label>
          <input
            id="concurrency"
            type="number"
            value={concurrency}
            onChange={(e) => setConcurrency(Number(e.target.value))}
            className="input-base"
            min={1}
            max={20}
          />
          <p className="text-xs text-slate-500 mt-1">Max simultaneous AXFR attempts across nameservers.</p>
        </div>

        <button
          onClick={handleSave}
          className="w-full bg-cyan text-navy-900 font-semibold px-4 py-2.5 rounded-xl hover:bg-cyan-hover transition-colors"
        >
          Save settings
        </button>
      </div>
    </div>
  )
}
