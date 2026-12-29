import * as assert from 'assert';
import * as crypto from 'crypto';
import {
  DEFAULT_POSTGRES_IDEMPOTENCY_TABLE,
  POSTGRES_IDEMPOTENCY_SCHEMA_SQL,
  PostgresIdempotencyStore,
  PostgresQueryClient,
  PostgresQueryResult,
  StripeWebhookGuard
} from '../src/index.js';

interface SimulatedRow {
  event_id: string;
  status: 'PENDING' | 'COMPLETED' | 'FAILED';
  expires_at: number;
  result_summary: unknown;
  last_error: string | null;
  locked_at: number;
  updated_at: number;
}

class MockPostgresPool implements PostgresQueryClient {
  public readonly rows = new Map<string, SimulatedRow>();
  public readonly calls: Array<{ text: string; values?: unknown[] }> = [];
  public nowMs: number;
  public omitRowCount = false;

  constructor(initialNowMs: number = Date.now()) {
    this.nowMs = initialNowMs;
  }

  async query(text: string, values?: unknown[]): Promise<PostgresQueryResult> {
    this.calls.push({ text, values });
    const normalized = text.replace(/\s+/g, ' ').trim();

    if (/^CREATE TABLE IF NOT EXISTS/i.test(normalized)) {
      return { rows: [], rowCount: null };
    }

    if (/^INSERT INTO\s+[a-zA-Z0-9_.]+\s+\(event_id,/i.test(normalized)) {
      const eventId = String(values?.[0]);
      const ttlSeconds = Number(values?.[1]);
      const existing = this.rows.get(eventId);
      const nextExpiry = this.nowMs + ttlSeconds * 1000;

      if (!existing) {
        this.rows.set(eventId, {
          event_id: eventId,
          status: 'PENDING',
          expires_at: nextExpiry,
          result_summary: null,
          last_error: null,
          locked_at: this.nowMs,
          updated_at: this.nowMs
        });
        return this.omitRowCount
          ? { rows: [{ event_id: eventId }] }
          : { rows: [{ event_id: eventId }], rowCount: 1 };
      }

      const canTakeOver = existing.status === 'FAILED' || existing.expires_at <= this.nowMs;
      if (!canTakeOver) {
        return this.omitRowCount ? { rows: [] } : { rows: [], rowCount: 0 };
      }

      this.rows.set(eventId, {
        event_id: eventId,
        status: 'PENDING',
        expires_at: nextExpiry,
        result_summary: null,
        last_error: null,
        locked_at: this.nowMs,
        updated_at: this.nowMs
      });
      return this.omitRowCount
        ? { rows: [{ event_id: eventId }] }
        : { rows: [{ event_id: eventId }], rowCount: 1 };
    }

    if (/^UPDATE\s+[a-zA-Z0-9_.]+\s+SET status = 'COMPLETED'/i.test(normalized)) {
      const eventId = String(values?.[0]);
      const rawSummary = values?.[1];
      const existing = this.rows.get(eventId);
      if (!existing) {
        return { rows: [], rowCount: 0 };
      }
      existing.status = 'COMPLETED';
      existing.result_summary = typeof rawSummary === 'string' ? JSON.parse(rawSummary) : null;
      existing.last_error = null;
      existing.updated_at = this.nowMs;
      return { rows: [], rowCount: 1 };
    }

    if (/^UPDATE\s+[a-zA-Z0-9_.]+\s+SET status = 'FAILED'/i.test(normalized)) {
      const eventId = String(values?.[0]);
      const errorMessage = String(values?.[1]);
      const rawSummary = values?.[2];
      const existing = this.rows.get(eventId);
      if (!existing) {
        return { rows: [], rowCount: 0 };
      }
      existing.status = 'FAILED';
      existing.last_error = errorMessage;
      existing.result_summary = typeof rawSummary === 'string' ? JSON.parse(rawSummary) : null;
      existing.updated_at = this.nowMs;
      return { rows: [], rowCount: 1 };
    }

    if (/^DELETE FROM\s+[a-zA-Z0-9_.]+/i.test(normalized)) {
      const eventId = String(values?.[0]);
      const existing = this.rows.get(eventId);
      if (existing && existing.status === 'PENDING') {
        this.rows.delete(eventId);
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }

    if (/^SELECT status FROM\s+[a-zA-Z0-9_.]+/i.test(normalized)) {
      const eventId = String(values?.[0]);
      const existing = this.rows.get(eventId);
      if (!existing || existing.expires_at <= this.nowMs) {
        return { rows: [], rowCount: 0 };
      }
      return { rows: [{ status: existing.status }], rowCount: 1 };
    }

    throw new Error(`Unexpected SQL in mock pool: ${normalized}`);
  }
}

async function runTests() {
  console.log('🧪 Starting PostgresIdempotencyStore test suite...');

  const baseTime = Date.parse('2026-12-28T12:00:00Z');
  const pool = new MockPostgresPool(baseTime);
  const store = new PostgresIdempotencyStore(pool);

  // Test 1: Schema DDL & ensureSchema()
  assert.ok(
    POSTGRES_IDEMPOTENCY_SCHEMA_SQL.includes(`CREATE TABLE IF NOT EXISTS ${DEFAULT_POSTGRES_IDEMPOTENCY_TABLE}`),
    'Schema SQL should create default stripe_webhook_events table'
  );
  assert.ok(
    POSTGRES_IDEMPOTENCY_SCHEMA_SQL.includes('event_id TEXT PRIMARY KEY'),
    'Schema SQL should define event_id as PRIMARY KEY'
  );
  await store.ensureSchema();
  assert.strictEqual(pool.calls[0].text, POSTGRES_IDEMPOTENCY_SCHEMA_SQL);
  console.log('✅ Test 1 Passed: Schema SQL constant exported and ensureSchema() executes DDL.');

  // Test 2: Table name validation & schema-qualified custom table
  const customStore = new PostgresIdempotencyStore(pool, { tableName: 'payments.webhook_events' });
  assert.ok(
    customStore.getSchemaSql().includes('CREATE TABLE IF NOT EXISTS payments.webhook_events'),
    'Custom schema-qualified table should be used in DDL'
  );
  assert.ok(
    customStore.getSchemaSql().includes('idx_payments_webhook_events_expires_at'),
    'Index name should replace dots with underscores for schema-qualified tables'
  );
  assert.throws(
    () => new PostgresIdempotencyStore(pool, { tableName: 'events; DROP TABLE users;--' }),
    'Unsafe table name must throw'
  );
  console.log('✅ Test 2 Passed: Custom table names supported and invalid identifiers rejected.');

  // Test 3: New event lock acquisition & parameterized queries
  const evtId = "evt_pg_new_'1";
  const acquired = await store.acquireLock(evtId, 60);
  const insertCall = pool.calls[pool.calls.length - 1];
  assert.strictEqual(acquired, true, 'First acquireLock must return true');
  assert.strictEqual(await store.getStatus(evtId), 'PENDING', 'New lock should have PENDING status');
  assert.ok(!insertCall.text.includes(evtId), 'eventId must be parameterized, never interpolated into SQL');
  assert.deepStrictEqual(insertCall.values, [evtId, 60]);
  console.log('✅ Test 3 Passed: New event lock acquired with parameterized SQL.');

  // Test 4: Duplicate event ignored while PENDING
  const dupPending = await store.acquireLock(evtId, 60);
  assert.strictEqual(dupPending, false, 'Concurrent/duplicate acquireLock while PENDING must return false');
  console.log('✅ Test 4 Passed: Duplicate lock acquisition suppressed while PENDING.');

  // Test 5: Completion persists summary and continues suppressing duplicates until expiry
  await store.markCompleted(evtId, { processedAt: '2026-12-28T12:00:01Z' });
  assert.strictEqual(await store.getStatus(evtId), 'COMPLETED');
  assert.deepStrictEqual(pool.rows.get(evtId)?.result_summary, { processedAt: '2026-12-28T12:00:01Z' });
  assert.strictEqual(await store.acquireLock(evtId, 60), false, 'Unexpired COMPLETED event must stay locked');
  console.log('✅ Test 5 Passed: markCompleted records COMPLETED status and blocks unexpired duplicates.');

  // Test 6: Expired lock takeover (both expired COMPLETED and expired PENDING)
  pool.nowMs = baseTime + 61_000;
  assert.strictEqual(await store.getStatus(evtId), null, 'Expired record should report null status');
  const reacquiredCompleted = await store.acquireLock(evtId, 120);
  assert.strictEqual(reacquiredCompleted, true, 'Expired COMPLETED record should be reclaimable');
  assert.strictEqual(await store.getStatus(evtId), 'PENDING');
  assert.strictEqual(pool.rows.get(evtId)?.result_summary, null, 'Reacquired lock should clear stale result_summary');

  pool.nowMs = baseTime + 61_000 + 121_000;
  const reacquiredPending = await store.acquireLock(evtId, 60);
  assert.strictEqual(reacquiredPending, true, 'Expired PENDING lock should be taken over');
  console.log('✅ Test 6 Passed: Expired PENDING and COMPLETED locks are atomically taken over.');

  // Test 7: Failure releases lock for immediate retry
  const failEvt = 'evt_pg_fail_1';
  assert.strictEqual(await store.acquireLock(failEvt, 300), true);
  await store.markFailed(failEvt, 'downstream timeout');
  assert.strictEqual(await store.getStatus(failEvt), 'FAILED');
  assert.strictEqual(pool.rows.get(failEvt)?.last_error, 'downstream timeout');
  assert.strictEqual(await store.acquireLock(failEvt, 300), true, 'FAILED event must allow immediate retry');
  assert.strictEqual(pool.rows.get(failEvt)?.last_error, null, 'Retry lock should clear previous last_error');
  await store.markCompleted(failEvt, { retried: true });
  assert.strictEqual(await store.getStatus(failEvt), 'COMPLETED');
  console.log('✅ Test 7 Passed: markFailed enables immediate retry lock acquisition.');

  // Test 8: releaseLock removes PENDING locks without deleting COMPLETED records
  const releaseEvt = 'evt_pg_release_1';
  assert.strictEqual(await store.acquireLock(releaseEvt, 300), true);
  await store.releaseLock(releaseEvt);
  assert.strictEqual(await store.getStatus(releaseEvt), null);
  assert.strictEqual(await store.acquireLock(releaseEvt, 300), true);

  await store.releaseLock(failEvt);
  assert.strictEqual(await store.getStatus(failEvt), 'COMPLETED', 'releaseLock must not delete COMPLETED events');
  console.log('✅ Test 8 Passed: releaseLock frees PENDING locks and preserves COMPLETED records.');

  // Test 9: Invalid TTL rejection & fallback when rowCount is omitted
  await assert.rejects(() => store.acquireLock('evt_bad_ttl', 0), RangeError);
  await assert.rejects(() => store.acquireLock('evt_bad_ttl', -10), RangeError);
  await assert.rejects(() => store.acquireLock('evt_bad_ttl', Number.NaN), RangeError);

  pool.omitRowCount = true;
  assert.strictEqual(await store.acquireLock('evt_no_rowcount', 60), true);
  assert.strictEqual(await store.acquireLock('evt_no_rowcount', 60), false);
  pool.omitRowCount = false;
  console.log('✅ Test 9 Passed: Invalid TTL rejected and rows.length fallback verified.');

  // Test 10: Integration with StripeWebhookGuard
  const secret = 'whsec_test_pg_integration_12345';
  const guard = new StripeWebhookGuard({ webhookSecret: secret, store });
  let attempts = 0;
  guard.on('checkout.session.completed', async () => {
    attempts++;
    if (attempts === 1) {
      throw new Error('Temporary DB blip');
    }
  });

  const ts = Math.floor(Date.now() / 1000);
  const body = JSON.stringify({
    id: 'evt_pg_guard_1',
    type: 'checkout.session.completed',
    created: ts,
    data: { object: { id: 'cs_test_1' } }
  });
  const sig = crypto.createHmac('sha256', secret).update(`${ts}.${body}`, 'utf8').digest('hex');
  const header = `t=${ts},v1=${sig}`;

  const first = await guard.processEvent(body, header);
  assert.strictEqual(first.status, 'HANDLER_ERROR');
  assert.strictEqual(await store.getStatus('evt_pg_guard_1'), 'FAILED');

  const second = await guard.processEvent(body, header);
  assert.strictEqual(second.status, 'PROCESSED');
  assert.strictEqual(attempts, 2);
  assert.strictEqual(await store.getStatus('evt_pg_guard_1'), 'COMPLETED');

  const third = await guard.processEvent(body, header);
  assert.strictEqual(third.status, 'DUPLICATE_IGNORED');
  assert.strictEqual(attempts, 2);
  console.log('✅ Test 10 Passed: StripeWebhookGuard works end-to-end with PostgresIdempotencyStore.');

  console.log('🎉 ALL POSTGRES STORE TESTS PASSED SUCCESSFULLY (10/10)!');
}

runTests().catch((err) => {
  console.error('❌ Postgres store test failed:', err);
  process.exit(1);
});
