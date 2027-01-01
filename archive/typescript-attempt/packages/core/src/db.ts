import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { SCHEMA_SQL } from './schema.js';

export interface Migration {
  version: string;
  sql: string;
  downSql?: string;
}

export const MIGRATIONS: Migration[] = [
  {
    version: '001_initial_schema',
    sql: SCHEMA_SQL,
    downSql: '-- Manual rollback: restore from backup or drop tables in reverse dependency order',
  },
  {
    version: '002_gateway_metrics_indexes',
    sql: `
      CREATE INDEX IF NOT EXISTS idx_receipts_decision ON execution_receipts(decision_id);
      CREATE INDEX IF NOT EXISTS idx_decisions_org_time ON decisions(org_id, decided_at);
      CREATE INDEX IF NOT EXISTS idx_evidence_org_seq ON evidence_records(org_id, sequence);
    `,
  },
];

export class Database {
  public readonly db: DatabaseSync;
  public readonly filePath: string;

  constructor(filePath = ':memory:') {
    this.filePath = filePath;
    if (filePath !== ':memory:') {
      const dir = path.dirname(filePath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new DatabaseSync(filePath);
    if (filePath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
    } else {
      this.db.exec('PRAGMA foreign_keys = ON;');
    }
    this.runMigrations();
  }

  runMigrations(): string[] {
    this.db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TEXT NOT NULL);`);
    const applied = new Set<string>();
    const rows = this.db.prepare('SELECT version FROM schema_migrations').all() as Array<{ version: string }>;
    for (const r of rows) applied.add(r.version);
    const newlyApplied: string[] = [];
    for (const m of MIGRATIONS) {
      if (applied.has(m.version)) continue;
      this.db.exec('BEGIN');
      try {
        this.db.exec(m.sql);
        this.db.prepare('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)').run(
          m.version,
          new Date().toISOString()
        );
        this.db.exec('COMMIT');
        newlyApplied.push(m.version);
      } catch (err) {
        this.db.exec('ROLLBACK');
        throw err;
      }
    }
    return newlyApplied;
  }

  get<T = Record<string, unknown>>(sql: string, ...params: unknown[]): T | undefined {
    const stmt = this.db.prepare(sql);
    return stmt.get(...(params as never[])) as T | undefined;
  }

  all<T = Record<string, unknown>>(sql: string, ...params: unknown[]): T[] {
    const stmt = this.db.prepare(sql);
    return stmt.all(...(params as never[])) as T[];
  }

  run(sql: string, ...params: unknown[]): { changes: number | bigint; lastInsertRowid: number | bigint } {
    const stmt = this.db.prepare(sql);
    return stmt.run(...(params as never[]));
  }

  transaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const res = fn();
      this.db.exec('COMMIT');
      return res;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  close(): void {
    this.db.close();
  }
}
