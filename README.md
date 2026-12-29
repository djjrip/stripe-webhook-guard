# 🛡️ Stripe Webhook Guard

> **Lightweight, zero-runtime-dependency Stripe webhook signature verification, idempotency locking, and duplicate-suppression toolkit for Node.js & TypeScript.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.3%2B-blue)](https://www.typescriptlang.org/)

---

## 💥 The Problem
Stripe webhook delivery guarantees are **"at-least-once."** During network timeouts, deploy spikes, or serverless cold starts:
1. Stripe automatically retries failed/delayed webhooks.
2. Concurrent retries cause **race conditions** and duplicate order fulfillment / double-charging.
3. Serverless edge functions timing out after 10s cause Stripe to mark endpoints as broken.

**Stripe Webhook Guard** provides HMAC SHA-256 signature verification, pluggable idempotency locking (`MemoryIdempotencyStore` for local dev/tests and `PostgresIdempotencyStore` for production), and a static `WebhookAuditor` scanner CLI.

---

## 🏗️ Architecture

```mermaid
sequenceDiagram
    autonumber
    participant Stripe as Stripe API
    participant Guard as StripeWebhookGuard
    participant DB as Idempotency Store (PostgreSQL / Memory)
    participant Handler as Business Logic Handler

    Stripe->>Guard: POST /webhooks/stripe (Raw Body + Signature)
    Guard->>Guard: Verify HMAC SHA256 & Timestamp Freshness
    alt Invalid Signature
        Guard-->>Stripe: 400 Bad Request (Signature Failed)
    end
    Guard->>DB: acquireLock(eventId, ttl=600s)
    alt Lock Already Held (Duplicate Event)
        DB-->>Guard: false (Lock Exists)
        Guard-->>Stripe: 200 OK (DUPLICATE_IGNORED)
    else Lock Acquired
        DB-->>Guard: true (New Event)
        Guard->>Handler: execute(event)
        Handler-->>Guard: void / result
        Guard->>DB: markCompleted(eventId)
        Guard-->>Stripe: 200 OK (PROCESSED)
    end
```

---

## 🚀 Quickstart

### 1. Installation
> **Package status:** `stripe-webhook-guard` is **not yet published to the npm registry** (automated release workflow ready in [`.github/workflows/release-npm.yml`](.github/workflows/release-npm.yml)). Install directly from GitHub until the first npm publish:

```bash
npm install github:djjrip/stripe-webhook-guard
```

Because TypeScript build output (`dist/`) is not committed to git, if you want to run the CLI or import compiled artifacts locally before the npm publish:

```bash
git clone https://github.com/djjrip/stripe-webhook-guard.git
cd stripe-webhook-guard
npm ci && npm run build
node bin/cli.js audit ./src/routes
```

Once published to npm, standard `npm install stripe-webhook-guard` and `npx stripe-webhook-guard audit ./src/routes` will work directly.

### 2. Idempotency Stores

This package ships two built-in `IdempotencyStore` implementations (and zero extra runtime dependencies — no Redis adapter is bundled):

| Store | Export Name | Intended Use | Persistence |
| --- | --- | --- | --- |
| In-memory | `MemoryIdempotencyStore` (default) | Local development & unit tests | Process-local `Map` with TTL eviction |
| PostgreSQL | `PostgresIdempotencyStore` | Production multi-instance services | Any `pg.Pool`-compatible `{ query(text, values) }` client |

#### Local Development & Tests (`MemoryIdempotencyStore`)
```typescript
import express from 'express';
import { MemoryIdempotencyStore, StripeWebhookGuard } from 'stripe-webhook-guard';

const app = express();
const guard = new StripeWebhookGuard({
  webhookSecret: process.env.STRIPE_WEBHOOK_SECRET,
  store: new MemoryIdempotencyStore() // Default when `store` is omitted
});

guard.on('checkout.session.completed', async (event) => {
  const session = event.data.object as { id: string; amount_total: number };
  console.log(`Paid: ${session.id} for $${session.amount_total / 100}`);
});

// Express webhook endpoint (must use raw body for HMAC verification)
app.post(
  '/api/webhooks/stripe',
  express.raw({ type: 'application/json' }),
  async (req, res) => {
    const result = await guard.processEvent(
      req.body,
      req.headers['stripe-signature'] as string
    );

    if (!result.success && result.status === 'SIGNATURE_FAILED') {
      return res.status(400).send(result.message);
    }

    return res.status(200).json(result);
  }
);

app.listen(3000, () => console.log('Webhook server running on :3000'));
```

#### Production (`PostgresIdempotencyStore`)
`PostgresIdempotencyStore` accepts any `pg.Pool` / `pg.Client`-compatible object implementing `{ query(text: string, values?: unknown[]): Promise<{ rows: unknown[]; rowCount?: number | null }> }`. It uses an atomic `INSERT ... ON CONFLICT (event_id) DO UPDATE` query that:
- suppresses unexpired `PENDING` and `COMPLETED` duplicates,
- allows immediate retry after `FAILED`, and
- atomically takes over expired locks (`expires_at <= NOW()`).

```typescript
import { Pool } from 'pg';
import {
  POSTGRES_IDEMPOTENCY_SCHEMA_SQL,
  PostgresIdempotencyStore,
  StripeWebhookGuard
} from 'stripe-webhook-guard';

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const store = new PostgresIdempotencyStore(pool);

// Run once during startup or apply POSTGRES_IDEMPOTENCY_SCHEMA_SQL in your migration tool
await store.ensureSchema();

const guard = new StripeWebhookGuard({
  webhookSecret: process.env.STRIPE_WEBHOOK_SECRET,
  store
});
```

You can also pass a custom (optionally schema-qualified) table name: `new PostgresIdempotencyStore(pool, { tableName: 'payments.stripe_webhook_events' })` and inspect its DDL via `store.getSchemaSql()` or import `POSTGRES_IDEMPOTENCY_SCHEMA_SQL` directly for the default `stripe_webhook_events` table.

`PostgresIdempotencyStore` also provides `releaseLock(eventId)` to delete an in-progress `PENDING` lock without removing `COMPLETED` records.

---

## 🧪 Running Tests

```bash
npm ci
npm run build
npm test
```

Runs the TypeScript test build and executes:
- `tests/guard.test.ts` (7 checks: valid event, duplicate suppression, invalid signature, Express & Next.js `WebhookAuditor` fixtures, retry after `FAILED`, and fail-closed missing/blank signature header)
- `tests/postgres-store.test.ts` (10 checks: schema DDL, table validation, parameterized lock acquisition, duplicate suppression, completion, expired lock takeover, failure retry, `releaseLock`, invalid TTL / `rowCount` fallback, and end-to-end `StripeWebhookGuard` integration)

---

## Need a Done-For-You Stripe Webhook Audit?

Shipping payments in production and want someone to audit your raw-body handling, idempotency guarantees, retry safety, and edge-case failure modes?

* **$150 Trial — Payment Ops Review:** Quick, focused diagnostic & actionable hardening plan — **[Book via Payment Ops](https://djjrip.github.io/payment-ops.html)**
* **$499 Audit — Stripe Webhook Reliability Audit:** Deep audit, interactive diagnostic, remediation roadmap, and verification checklist — **[Start at djjrip.github.io/audit.html](https://djjrip.github.io/audit.html)** ([Direct Stripe Checkout](https://buy.stripe.com/dRmdRb1NiaYpeDh6h20Fi04))
* **$1,750 Two-Week Systems Security Sprint:** Turnkey Express/Next.js/Rust telemetry & billing hardening — **[See Scoped Sprints](https://djjrip.github.io/hire-now.html)**
* **Direct Inquiries:** Jayson Quindao (Founder, GG Loop LLC) — **[jquindao1@icloud.com](mailto:jquindao1@icloud.com?subject=Stripe%20Webhook%20Audit)** | **[GitHub](https://github.com/djjrip)**

---

## 📄 License
MIT License. Built by **[GG Loop LLC](https://djjrip.github.io/payment-ops.html)**.
