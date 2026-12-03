/**
 * Scan form behaviour: authorisation gating, domain validation,
 * and demo-mode labelling.
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { ScanForm } from '@/components/scan/ScanForm'

function setup() {
  const onSubmit = vi.fn()
  render(<ScanForm onSubmit={onSubmit} loading={false} />)
  const input = screen.getByLabelText(/Domain to audit/i) as HTMLInputElement
  const consent = screen.getByLabelText(/I confirm/) as HTMLInputElement
  const submit = screen.getByRole('button', { name: /Start Audit/i }) as HTMLButtonElement
  return { onSubmit, input, consent, submit }
}

describe('ScanForm', () => {
  it('does not submit without the authorisation checkbox', () => {
    const { onSubmit, input, consent, submit } = setup()
    fireEvent.change(input, { target: { value: 'example.com' } })
    expect(consent.checked).toBe(false)
    expect(submit.disabled).toBe(true)
    fireEvent.click(submit)
    expect(onSubmit).not.toHaveBeenCalled()
  })

  it('submits a validated domain with consent given', () => {
    const { onSubmit, input, consent, submit } = setup()
    fireEvent.change(input, { target: { value: 'example.com' } })
    fireEvent.click(consent)
    fireEvent.click(submit)
    expect(onSubmit).toHaveBeenCalledWith('example.com', {
      zone_transfer: true,
      dnssec: true,
    })
  })

  it('rejects an IP address input', async () => {
    const { onSubmit, input, consent, submit } = setup()
    fireEvent.change(input, { target: { value: '192.168.1.1' } })
    fireEvent.click(consent)
    fireEvent.click(submit)
    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/IP/i)
    })
    expect(onSubmit).not.toHaveBeenCalled()
  })

  it('labels the vulnerable demo domain as DEMO MODE', async () => {
    const { input } = setup()
    fireEvent.change(input, { target: { value: 'vulnerable.example' } })
    await waitFor(() => {
      expect(screen.getByRole('note')).toHaveTextContent(/DEMO MODE/i)
      expect(screen.getByRole('note')).toHaveTextContent(/fixture/i)
    })
  })

  it('does not show a demo banner for a live domain', () => {
    const { input } = setup()
    fireEvent.change(input, { target: { value: 'zonetransfer.me' } })
    expect(screen.queryByRole('note')).not.toBeInTheDocument()
  })
})
