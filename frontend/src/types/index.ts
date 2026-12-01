// ---- API response types ----

export interface NameserverInfo {
  hostname: string
  ipv4: string[]
  ipv6: string[]
  response_time_ms: number | null
  reachable: boolean
  error: string | null
}

export interface AXFRResult {
  nameserver: string
  ip: string
  status: 'refused' | 'timeout' | 'vulnerable' | 'error'
  record_count: number | null
  record_preview: string[] | null
  error_detail: string | null
  duration_ms: number | null
}

export interface ChainNode {
  level: string
  signed: boolean
  status: 'pass' | 'warn' | 'fail'
  note: string
}

export interface KeyInfo {
  algorithm: string
  algorithm_number: number
  key_tag: number
  key_size_bits: number | null
  flags: number
  type: 'KSK' | 'ZSK'
}

export interface AlgorithmIssue {
  key_tag: number
  algorithm: string
  algorithm_number: number
  issue: string
  severity: string
}

export interface RRSIGEntry {
  key_tag: number
  expiration?: string
  inception?: string
  type_covered: string
}

export interface DNSSECResult {
  enabled: boolean
  dnskey_present: boolean
  ds_present_at_parent: boolean
  chain_of_trust: ChainNode[]
  ksk_info: KeyInfo[]
  zsk_info: KeyInfo[]
  rrsig_expired: RRSIGEntry[]
  rrsig_not_yet_valid: RRSIGEntry[]
  signature_valid: boolean
  algorithm_issues: AlgorithmIssue[]
  nsec_nsec3_present: boolean
  errors: string[]
}

export interface Finding {
  id: string
  title: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  affected: string
  evidence: string
  explanation: string
  remediation: string
  rfc: string
}

export interface ScanSummary {
  id: string
  domain: string
  status: 'pending' | 'running' | 'done' | 'failed'
  created_at: string | null
  finished_at: string | null
  duration_seconds: number | null
  score: number | null
  grade: string | null
}

export interface ScanResult extends ScanSummary {
  ns_records: NameserverInfo[] | null
  axfr_results: AXFRResult[] | null
  dnssec_results: DNSSECResult | null
  findings: Finding[] | null
  options: {
    zone_transfer: boolean
    dnssec: boolean
  }
  error_message: string | null
}

export interface ScanEvent {
  type: string
  stage?: string
  label?: string
  status?: string
  error?: string
  message?: string
  severity?: string
  scan_id?: string
  score?: number
  grade?: string
  domain?: string
  ts: string
}

export interface HistoryResponse {
  total: number
  offset: number
  limit: number
  items: ScanSummary[]
}

export interface StartScanPayload {
  domain: string
  consent: boolean
  options: {
    zone_transfer: boolean
    dnssec: boolean
  }
}
