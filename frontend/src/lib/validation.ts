/**
 * Client-side domain validation matching backend rules.
 * Rejects IPs, single labels, invalid chars; strips URLs.
 */

const LABEL_RE = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/

export function sanitiseDomain(raw: string): string {
  let s = raw.trim().toLowerCase()
  if (s.includes('://')) {
    try {
      const u = new URL(s)
      s = u.hostname
    } catch {
      /* fallthrough */
    }
  }
  s = s.split('/')[0].split('?')[0].split('#')[0]
  if (s.includes(':')) s = s.split(':')[0]
  return s.replace(/\.$/, '')
}

export function validateDomain(raw: string): { ok: boolean; error?: string; value?: string } {
  const cleaned = sanitiseDomain(raw)
  if (!cleaned) return { ok: false, error: 'Enter a domain name to scan.' }

  // Bare IP check
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleaned) || cleaned.includes(':')) {
    return { ok: false, error: 'IP addresses are not supported — enter a domain name.' }
  }

  if (cleaned === 'localhost' || cleaned.endsWith('.localhost') || cleaned.endsWith('.internal') || cleaned.endsWith('.local')) {
    return { ok: false, error: 'Internal and localhost domains cannot be scanned.' }
  }

  const labels = cleaned.split('.')
  if (labels.length < 2) {
    return { ok: false, error: 'Domain must include a TLD, e.g. example.com' }
  }

  for (const label of labels) {
    if (!LABEL_RE.test(label)) {
      return { ok: false, error: `Invalid characters in domain part: "${label}"` }
    }
  }

  if (cleaned.length > 253) return { ok: false, error: 'Domain name too long (max 253 chars).' }

  return { ok: true, value: cleaned }
}
