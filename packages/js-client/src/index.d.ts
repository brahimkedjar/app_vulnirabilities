export interface VulnScanClientOptions {
  baseUrl?: string;
  fetchImpl?: typeof fetch;
}

export interface RequestOptions {
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

export interface ScanOptions {
  active_scan?: boolean;
  allowed_hosts?: string[];
  cookies?: Record<string, string>;
  depth?: number;
  enable_dependencies?: boolean;
  enable_secrets?: boolean;
  enable_taint?: boolean;
  exclude?: string[];
  language?: string | null;
  max_pages?: number;
  min_severity?: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | null;
  request_delay?: number;
  request_headers?: Record<string, string>;
  timeout?: number;
  user_agent?: string | null;
}

export interface ScanJob {
  job_id: string;
  target: string;
  status: 'queued' | 'running' | 'completed' | 'failed';
  created_at?: string;
  started_at?: string;
  completed_at?: string | null;
  error?: string | null;
  result?: {
    target: string;
    summary: Record<string, unknown>;
    findings: Array<Record<string, unknown>>;
    report_format: string;
    scanner_version: string;
  };
}

export class VulnScanApiError extends Error {
  status: number;
  body: unknown;
  constructor(message: string, options?: { status?: number; body?: unknown });
}

export class VulnScanClient {
  constructor(options?: VulnScanClientOptions);
  baseUrl: string;
  health(options?: RequestOptions): Promise<Record<string, unknown>>;
  tools(options?: RequestOptions): Promise<Record<string, unknown>>;
  reports(options?: RequestOptions): Promise<Record<string, unknown>>;
  validateScope(scope: Record<string, unknown>, options?: RequestOptions): Promise<Record<string, unknown>>;
  startScan(target: string, scanOptions?: ScanOptions, options?: RequestOptions): Promise<ScanJob>;
  getJob(jobId: string, options?: RequestOptions): Promise<ScanJob>;
  getReport(jobId: string, format?: 'json' | 'html' | 'text' | 'sarif', options?: RequestOptions): Promise<string>;
  streamUrl(jobId: string): string;
  waitForJob(jobId: string, options?: {
    intervalMs?: number;
    timeoutMs?: number;
    signal?: AbortSignal;
    onUpdate?: (job: ScanJob) => void;
  }): Promise<ScanJob>;
}

