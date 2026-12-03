// ---- API response types ----

export const DEMO_DOMAINS = ['vulnerable.example', 'example.com'] as const
export const isDemoDomain = (d: string) => (DEMO_DOMAINS as readonly string[]).includes(d)

export interface NameserverInfo {
  hostname: string
  ipv4: string[]
  ipv6: string[]
  dns_resolved: boolean
  responsive: boolean
  soa_status: string | null
  soa_status_label: string | null
  tcp_connect: string | null
  response_time_ms: number | null
  /** Legacy alias of `responsive` (kept for API compatibility) */
  reachable: boolean
  error: string | null
}

export type AXFRStatus =
  | 'success'
  | 'refused'
  | 'timeout'
  | 'network_error'
  | 'invalid_response'
  /** legacy value from older scans */
  | 'vulnerable'

export interface AXFRResult {
  nameserver: string
  ip: string
  status: AXFRStatus
  vulnerable: boolean
  record_count: number | null
  record_preview: string[] | null
  query_type: string
  transport: string
  timestamp: string | null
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
  record: string
}

export interface AlgorithmIssue {
  key_tag: number
  algorithm: string
  algorithm_number: number
  record: string
  issue: string
  severity: string
  evidence: string
}

export interface RRSIGEntry {
  key_tag: number
  expiration?: string
  inception?: string
  type_covered: string
  algorithm?: string
  algorithm_number?: number
}

export type DNSSECValidationStatus =
  | 'secure'
  | 'insecure'
  | 'bogus'
  | 'indeterminate'
  | 'error'

export interface DNSSECResult {
  validation_status: DNSSECValidationStatus
  validation_status_label: string
  validation_reason: string
  enabled: boolean
  dnskey_present: boolean
  ds_present_at_parent: boolean
  ds_status: 'present' | 'missing' | 'error' | 'unknown'
  ds_error: string | null
  ds_matched_dnskey: boolean | null
  rrsig_present: boolean
  rrsig_source: string | null
  signature_valid: boolean | null
  nsec_nsec3_present: boolean
  nsec_type: string | null
  chain_of_trust: ChainNode[]
  ksk_info: KeyInfo[]
  zsk_info: KeyInfo[]
  rrsig_expired: RRSIGEntry[]
  rrsig_not_yet_valid: RRSIGEntry[]
  algorithm_issues: AlgorithmIssue[]
  resolver: { type: string; ip: string | null; validation: string }
  ad_bit: boolean
  errors: string[]
}

export type FindingType = 'vulnerability' | 'warning' | 'incomplete' | 'error'

export interface Finding {
  id: string
  title: string
  severity: 'critical' | 'high' | 'medium' | 'low'
  finding_type: FindingType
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
  scan_mode: 'live' | 'demo'
  is_demo: boolean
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
  mode?: 'live' | 'demo'
  partial?: boolean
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

