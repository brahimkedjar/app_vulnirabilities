const TERMINAL_STATUSES = new Set(['completed', 'failed']);

export class VulnScanApiError extends Error {
  constructor(message, { status = 0, body = null } = {}) {
    super(message);
    this.name = 'VulnScanApiError';
    this.status = status;
    this.body = body;
  }
}

export class VulnScanClient {
  constructor({ baseUrl = 'http://127.0.0.1:8765', fetchImpl = globalThis.fetch } = {}) {
    if (typeof fetchImpl !== 'function') {
      throw new TypeError('A Fetch API implementation is required. Use Node.js 18 or newer.');
    }
    this.baseUrl = baseUrl.replace(/\/$/, '');
    this.fetch = fetchImpl;
  }

  health(options) {
    return this.#request('/api/health', options);
  }

  tools(options) {
    return this.#request('/api/tools', options);
  }

  reports(options) {
    return this.#request('/api/reports', options);
  }

  validateScope(scope, options) {
    return this.#request('/api/scope/validate', {
      ...options,
      method: 'POST',
      body: { scope },
    });
  }

  startScan(target, scanOptions = {}, options = {}) {
    if (typeof target !== 'string' || target.trim() === '') {
      throw new TypeError('target must be a non-empty path or URL.');
    }
    return this.#request('/api/scan', {
      ...options,
      method: 'POST',
      body: { target: target.trim(), options: scanOptions },
    });
  }

  getJob(jobId, options) {
    return this.#request(`/api/jobs/${encodeURIComponent(jobId)}`, options);
  }

  async getReport(jobId, format = 'json', options = {}) {
    const response = await this.#requestRaw(
      `/api/jobs/${encodeURIComponent(jobId)}/report?format=${encodeURIComponent(format)}`,
      options,
    );
    return response.text();
  }

  streamUrl(jobId) {
    return `${this.baseUrl}/api/scan/stream/${encodeURIComponent(jobId)}`;
  }

  async waitForJob(jobId, {
    intervalMs = 500,
    timeoutMs = 300_000,
    signal,
    onUpdate,
  } = {}) {
    const startedAt = Date.now();
    while (true) {
      if (signal?.aborted) {
        throw signal.reason ?? new DOMException('The operation was aborted.', 'AbortError');
      }

      const job = await this.getJob(jobId, { signal });
      onUpdate?.(job);
      if (TERMINAL_STATUSES.has(job.status)) {
        if (job.status === 'failed') {
          throw new VulnScanApiError(job.error || 'Scan failed.', { body: job });
        }
        return job;
      }

      if (timeoutMs > 0 && Date.now() - startedAt >= timeoutMs) {
        throw new VulnScanApiError(`Timed out waiting for scan job ${jobId}.`);
      }
      await delay(intervalMs, signal);
    }
  }

  async #request(path, options = {}) {
    const response = await this.#requestRaw(path, options);
    if (response.status === 204) return null;
    return response.json();
  }

  async #requestRaw(path, { method = 'GET', body, headers, signal } = {}) {
    const response = await this.fetch(`${this.baseUrl}${path}`, {
      method,
      signal,
      headers: {
        Accept: 'application/json',
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });

    if (!response.ok) {
      const contentType = response.headers.get('content-type') || '';
      const errorBody = contentType.includes('application/json')
        ? await response.json().catch(() => null)
        : await response.text().catch(() => null);
      const detail = errorBody?.error || errorBody?.message || response.statusText;
      throw new VulnScanApiError(`VulnScan API request failed: ${detail}`, {
        status: response.status,
        body: errorBody,
      });
    }
    return response;
  }
}

function delay(milliseconds, signal) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(resolve, milliseconds);
    signal?.addEventListener('abort', () => {
      clearTimeout(timer);
      reject(signal.reason ?? new DOMException('The operation was aborted.', 'AbortError'));
    }, { once: true });
  });
}

