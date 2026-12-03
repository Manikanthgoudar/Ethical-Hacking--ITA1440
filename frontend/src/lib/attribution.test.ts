/**
 * Verifies no academic attribution text remains anywhere in the UI source.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const SRC = join(__dirname, '..')
const ROOT = join(__dirname, '..', '..')

const FORBIDDEN_PATTERNS: { pattern: RegExp; label: string }[] = [
  { pattern: /Manikanth/i, label: 'student name' },
  { pattern: /Mayuranathan/i, label: 'faculty name' },
  { pattern: /192311300/, label: 'registration number' },
  { pattern: /ITA1?\d{4}/, label: 'course code' },
  { pattern: /Ethical Hacking/i, label: 'course title' },
  { pattern: /Academic Project/i, label: 'academic project label' },
  { pattern: /Presented by/i, label: 'presented-by text' },
  { pattern: /Guided by/i, label: 'guided-by text' },
]

function collectSourceFiles(dir: string): string[] {
  const out: string[] = []
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'dist') continue
    const full = join(dir, name)
    if (statSync(full).isDirectory()) {
      out.push(...collectSourceFiles(full))
    } else if (/\.(tsx?|css|html)$/.test(name)) {
      // Skip this test file itself (it contains the patterns by definition)
      if (name === 'attribution.test.ts') continue
      out.push(full)
    }
  }
  return out
}

describe('academic attribution removal', () => {
  it('contains no academic identification text in any source file', () => {
    const files = collectSourceFiles(SRC)
    expect(files.length).toBeGreaterThan(20)
    const violations: string[] = []
    for (const file of files) {
      const content = readFileSync(file, 'utf8')
      for (const { pattern, label } of FORBIDDEN_PATTERNS) {
        if (pattern.test(content)) {
          violations.push(`${file}: ${label} (${pattern.source})`)
        }
      }
    }
    expect(violations).toEqual([])
  })

  it('index.html contains no attribution text', () => {
    const html = readFileSync(join(ROOT, 'index.html'), 'utf8')
    for (const { pattern } of FORBIDDEN_PATTERNS) {
      expect(pattern.test(html)).toBe(false)
    }
  })
})
