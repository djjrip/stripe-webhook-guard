import { IdempotencyStore } from './idempotency.js';

export type IdempotencyStatus = 'PENDING' | 'COMPLETED' | 'FAILED';

export interface PostgresQueryResult<TRow = unknown> {
  rows: TRow[];
  rowCount?: number | null;
}

/**
 * Minimal pg.Pool / pg.Client-compatible query interface (zero runtime dependencies).
 */
export interface PostgresQueryClient {
  query(text: string, values?: unknown[]): Promise<PostgresQueryResult>;
}

export interface PostgresIdempotencyStoreOptions {
  /**
   * Optional table name (optionally schema-qualified, e.g. "payments.stripe_webhook_events").
   * Defaults to "stripe_webhook_events".
   */
  tableName?: string;
}

export const DEFAULT_POSTGRES_IDEMPOTENCY_TABLE = 'stripe_webhook_events';

const SQL_IDENTIFIER_PATTERN = /^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$/;

function validateTableName(tableName: string): string {
  if (!SQL_IDENTIFIER_PATTERN.test(tableName)) {
    throw new Error(
      `Invalid PostgreSQL table name "${tableName}". Expected an identifier or schema-qualified identifier containing only letters, digits, and underscores.`
    );
  }
  return tableName;
}

function buildSchemaSql(tableName: string): string {
  const indexPrefix = tableName.replace(/\./g, '_');
  return [
    `CREATE TABLE IF NOT EXISTS ${tableName} (`,
    `  event_id TEXT PRIMARY KEY,`,
    `  status TEXT NOT NULL CHECK (status IN ('PENDING', 'COMPLETED', 'FAILED')),`,
    `  expires_at TIMESTAMPTZ NOT NULL,`,
    `  result_summary JSONB,`,
    `  last_error TEXT,`,
    `  locked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),`,
    `  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()`,
    `);`,
    ``,
    `CREATE INDEX IF NOT EXISTS idx_${indexPrefix}_expires_at`,
    `  ON ${tableName} (expires_at);`
  ].join('\n');
}

/**
 * DDL statement for the default PostgreSQL idempotency table used by PostgresIdempotencyStore.
 */
export const POSTGRES_IDEMPOTENCY_SCHEMA_SQL = buildSchemaSql(DEFAULT_POSTGRES_IDEMPOTENCY_TABLE);

/**
 * Production PostgreSQL idempotency store implementing atomic lock acquisition,
 * expired-lock takeover, and immediate retry after failure.
 */
export class PostgresIdempotencyStore implements IdempotencyStore {
  private readonly client: PostgresQueryClient;
  private readonly tableName: string;
  private readonly schemaSql: string;

  constructor(client: PostgresQueryClient, options: PostgresIdempotencyStoreOptions = {}) {
    this.client = client;
    this.tableName = validateTableName(options.tableName ?? DEFAULT_POSTGRES_IDEMPOTENCY_TABLE);
    this.schemaSql = buildSchemaSql(this.tableName);
  }

  /**
   * Returns the CREATE TABLE / CREATE INDEX DDL for this store's configured table name.
   */
  getSchemaSql(): string {
    return this.schemaSql;
  }

  /**
   * Ensures the idempotency table and expiration index exist.
   */
  async ensureSchema(): Promise<void> {
    await this.client.query(this.schemaSql);
  }

  /**
   * Atomically acquires an execution lock for the event ID.
   * Succeeds when the event is new, previously FAILED, or its prior lock/record has expired.
   */
  async acquireLock(eventId: string, ttlSeconds: number = 300): Promise<boolean> {
    if (!Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
      throw new RangeError(`ttlSeconds must be a positive finite number, received: ${ttlSeconds}`);
    }

    const sql = `
INSERT INTO ${this.tableName} (event_id, status, expires_at, result_summary, last_error, locked_at, updated_at)
VALUES ($1, 'PENDING', NOW() + ($2 * INTERVAL '1 second'), NULL, NULL, NOW(), NOW())
ON CONFLICT (event_id) DO UPDATE SET
  status = 'PENDING',
  expires_at = EXCLUDED.expires_at,
  result_summary = NULL,
  last_error = NULL,
  locked_at = NOW(),
  updated_at = NOW()
WHERE ${this.tableName}.status = 'FAILED'
   OR ${this.tableName}.expires_at <= NOW()
RETURNING event_id`.trim();

    const result = await this.client.query(sql, [eventId, ttlSeconds]);
    if (typeof result.rowCount === 'number') {
      return result.rowCount > 0;
    }
    return result.rows.length > 0;
  }

  /**
   * Marks the event as successfully processed and stores an optional JSON summary.
   */
  async markCompleted(eventId: string, resultSummary?: Record<string, unknown>): Promise<void> {
    const sql = `
UPDATE ${this.tableName}
SET status = 'COMPLETED',
    result_summary = $2::jsonb,
    last_error = NULL,
    updated_at = NOW()
WHERE event_id = $1`.trim();

    const serializedSummary = resultSummary !== undefined ? JSON.stringify(resultSummary) : null;
    await this.client.query(sql, [eventId, serializedSummary]);
  }

  /**
   * Marks the event as FAILED so subsequent retries can immediately re-acquire the lock.
   */
  async markFailed(eventId: string, error: string): Promise<void> {
    const sql = `
UPDATE ${this.tableName}
SET status = 'FAILED',
    last_error = $2,
    result_summary = $3::jsonb,
    updated_at = NOW()
WHERE event_id = $1`.trim();

    await this.client.query(sql, [eventId, error, JSON.stringify({ error })]);
  }

  /**
   * Releases an in-progress PENDING lock without removing COMPLETED records.
   */
  async releaseLock(eventId: string): Promise<void> {
    const sql = `
DELETE FROM ${this.tableName}
WHERE event_id = $1
  AND status = 'PENDING'`.trim();

    await this.client.query(sql, [eventId]);
  }

  /**
   * Returns the current status of an unexpired event record, or null if absent or expired.
   */
  async getStatus(eventId: string): Promise<IdempotencyStatus | null> {
    const sql = `
SELECT status
FROM ${this.tableName}
WHERE event_id = $1
  AND expires_at > NOW()
LIMIT 1`.trim();

    const result = await this.client.query(sql, [eventId]);
    const row = result.rows[0] as { status?: unknown } | undefined;
    if (!row) {
      return null;
    }

    if (row.status === 'PENDING' || row.status === 'COMPLETED' || row.status === 'FAILED') {
      return row.status;
    }
    return null;
  }
}
