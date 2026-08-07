import assert from 'node:assert/strict';
import { test } from 'node:test';
import { VulnScanApiError, VulnScanClient } from '../src/index.js';

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

test('starts a scan with normalized base URL and expected body', async () => {
  let captured;
  const client = new VulnScanClient({
    baseUrl: 'http://localhost:8765/',
    fetchImpl: async (url, options) => {
      captured = { url, options };
      return jsonResponse({ job_id: 'job-1', status: 'queued' }, 202);
    },
  });

  const job = await client.startScan('./src', { active_scan: false });
  assert.equal(job.job_id, 'job-1');
  assert.equal(captured.url, 'http://localhost:8765/api/scan');
  assert.deepEqual(JSON.parse(captured.options.body), {
    target: './src',
    options: { active_scan: false },
  });
});

test('waits until a job completes', async () => {
  const states = [
    { job_id: 'job-2', status: 'running' },
    { job_id: 'job-2', status: 'completed', result: { summary: { total: 3 } } },
  ];
  const client = new VulnScanClient({
    fetchImpl: async () => jsonResponse(states.shift()),
  });

  const job = await client.waitForJob('job-2', { intervalMs: 1 });
  assert.equal(job.status, 'completed');
  assert.equal(job.result.summary.total, 3);
});

test('raises a typed error for an API failure', async () => {
  const client = new VulnScanClient({
    fetchImpl: async () => jsonResponse({ error: 'unknown job' }, 404),
  });

  await assert.rejects(
    () => client.getJob('missing'),
    (error) => error instanceof VulnScanApiError && error.status === 404,
  );
});

test('rejects an empty target before making a request', async () => {
  const client = new VulnScanClient({ fetchImpl: async () => jsonResponse({}) });
  assert.throws(() => client.startScan('   '), /non-empty/);
});

