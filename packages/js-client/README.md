# @brahimkedjar/vulnscan-client

Typed, dependency-free JavaScript client for a local or privately hosted VulnScan Pro API.

```bash
npm install @brahimkedjar/vulnscan-client
```

```js
import { VulnScanClient } from '@brahimkedjar/vulnscan-client';

const client = new VulnScanClient({ baseUrl: 'http://127.0.0.1:8765' });
const job = await client.startScan('./src', { active_scan: false });
const completed = await client.waitForJob(job.job_id, {
  onUpdate: ({ status }) => console.log(status),
});

console.log(completed.result.summary);
```

The client supports health checks, tool inventory, scope validation, scan submission, polling, report downloads, and SSE URL generation. Node.js 18 or newer is required.

The scanner API should remain on localhost or behind enterprise authentication. Do not expose authenticated scan controls directly to the public internet.

