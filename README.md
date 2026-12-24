# Stripe Webhook Guard

> Early-stage Node.js/TypeScript reference implementation for Stripe webhook signature checks, event deduplication, and handler-failure reporting.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.3%2B-blue)](https://www.typescriptlang.org/)

## What this repository contains

- HMAC-SHA256 signature verification with timestamp-tolerance checking.
- Fail-closed behavior when a webhook secret is configured: missing or invalid signature headers are rejected.
- An idempotency-store interface and an in-memory implementation for local testing.
- Event-handler routing and explicit processing results.
- An AST-based audit helper for selected webhook-handler anti-patterns.

## Important production limitations

This repository is **not a turnkey production payment platform** and does not guarantee exactly-once business effects or zero payment loss.

The included `MemoryIdempotencyStore` is process-local and volatile. It loses state on restart and does not coordinate concurrent deliveries across multiple application instances. No durable PostgreSQL/Redis adapter is included in this repository.

Before production use, implement and independently test an `IdempotencyStore` backed by a shared durable database with atomic unique event acquisition. Keep business side effects idempotent and consider a transactional outbox where appropriate. Review the complete payment lifecycle, operational monitoring, retention, and recovery behavior for your own system.

If no `webhookSecret` is configured, signature verification is disabled. Configure a secret in any environment that receives real webhook traffic.

## Local setup

This repository is available as source code. Clone it and run its test/build scripts:

```bash
git clone https://github.com/djjrip/stripe-webhook-guard.git
cd stripe-webhook-guard
npm install
npm test
npm run build
```

## Express example

Pass the original raw request body to the guard. Do not JSON-parse and re-serialize the body before signature verification.

```typescript
import express from 'express';
import { StripeWebhookGuard } from './dist/index.js';

const app = express();
const secret = process.env.STRIPE_WEBHOOK_SECRET;
if (!secret) throw new Error('STRIPE_WEBHOOK_SECRET is required');

const guard = new StripeWebhookGuard({ webhookSecret: secret });

guard.on('checkout.session.completed', async (event) => {
  // Make the downstream business operation idempotent as well.
  console.log('Received checkout event:', event.id);
});

app.post('/api/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  const signature = req.header('stripe-signature');
  const result = await guard.processEvent(req.body, signature);

  if (result.status === 'SIGNATURE_FAILED') {
    return res.status(400).json({ error: result.message });
  }
  if (result.status === 'HANDLER_ERROR') {
    return res.status(500).json({ error: 'Webhook handler failed' });
  }
  return res.status(200).json({ received: true, status: result.status });
});

app.listen(3000);
```

## Commercial payment-operations services

GG LOOP LLC separately offers fixed-scope review services. These are human-delivered assessments, not a claim that this repository is production-ready.

- **$150 reconciliation trial:** [Start via Stripe Checkout](https://buy.stripe.com/9B628t3Vq7Md2Uz9te0Fi0p)
- **$499 webhook and settlement audit:** [Start via Stripe Checkout](https://buy.stripe.com/dRmdRb1NiaYpeDh6h20Fi04)
- **Technical source and issue history:** [GitHub profile](https://github.com/djjrip)

Customer engagements use sanitized exports and code excerpts only. Do not send API keys, passwords, payment-card data, or unredacted customer information through public channels. GG LOOP LLC is not a CPA firm and does not provide tax advice or accounting sign-off.

## License

MIT License.
