import { describe, it, expect } from 'vitest'
import { validateDomain, sanitiseDomain } from './validation'

describe('sanitiseDomain', () => {
  it('strips https://', () => expect(sanitiseDomain('https://example.com')).toBe('example.com'))
  it('strips path and query', () => expect(sanitiseDomain('http://example.com/path?x=1')).toBe('example.com'))
  it('lowercases', () => expect(sanitiseDomain('EXAMPLE.COM')).toBe('example.com'))
  it('strips port', () => expect(sanitiseDomain('example.com:443')).toBe('example.com'))
})

describe('validateDomain', () => {
  it('accepts valid domain', () => {
    const r = validateDomain('example.com')
    expect(r.ok).toBe(true)
    expect(r.value).toBe('example.com')
  })

  it('accepts subdomain', () => {
    expect(validateDomain('www.example.co.uk').ok).toBe(true)
  })

  it('rejects bare IP', () => {
    const r = validateDomain('192.168.1.1')
    expect(r.ok).toBe(false)
    expect(r.error).toMatch(/IP/i)
  })

  it('rejects single label', () => {
    const r = validateDomain('example')
    expect(r.ok).toBe(false)
  })

  it('rejects localhost', () => {
    const r = validateDomain('localhost')
    expect(r.ok).toBe(false)
  })

  it('rejects .local domain', () => {
    expect(validateDomain('printer.local').ok).toBe(false)
  })

  it('rejects underscore in label', () => {
    expect(validateDomain('bad_domain.com').ok).toBe(false)
  })

  it('rejects leading hyphen', () => {
    expect(validateDomain('-bad.example.com').ok).toBe(false)
  })

  it('strips URL and validates', () => {
    const r = validateDomain('https://example.com/scan')
    expect(r.ok).toBe(true)
    expect(r.value).toBe('example.com')
  })

  it('rejects empty string', () => {
    expect(validateDomain('').ok).toBe(false)
  })
})
