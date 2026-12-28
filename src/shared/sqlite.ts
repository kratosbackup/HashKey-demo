import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

type Param = string | number | null
export type Row = Record<string, Param>

export class Database {
  readonly #db: DatabaseSync

  constructor(path: string, schema: string) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    this.#db = new DatabaseSync(path)
    // FULL：提交返回即落盘，签名必须先落盘才能离开进程
    this.#db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000')
    this.#db.exec(schema)
  }

  all(sql: string, ...params: Param[]): Row[] {
    return this.#db.prepare(sql).all(...params) as Row[]
  }

  get(sql: string, ...params: Param[]): Row | undefined {
    return this.#db.prepare(sql).get(...params) as Row | undefined
  }

  run(sql: string, ...params: Param[]): number {
    return Number(this.#db.prepare(sql).run(...params).changes)
  }

  transaction<T>(fn: () => T): T {
    this.#db.exec('BEGIN IMMEDIATE')
    try {
      const result = fn()
      this.#db.exec('COMMIT')
      return result
    } catch (err) {
      this.#db.exec('ROLLBACK')
      throw err
    }
  }

  /** 首次写入后不可更改的键值；不一致时拒绝继续。 */
  pin(key: string, value: string): void {
    this.run('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT DO NOTHING', key, value)
    if (this.get('SELECT value FROM meta WHERE key = ?', key)!.value !== value) {
      throw new Error(`数据库中固定的 ${key} 与当前配置不一致，拒绝启动`)
    }
  }

  close(): void {
    this.#db.close()
  }
}

export const META_SCHEMA = 'CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;'

/** 进程互斥锁：由操作系统文件锁实现，kill -9 后自动释放。 */
export function acquireLock(dbPath: string): () => void {
  mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 })
  const lock = new DatabaseSync(`${dbPath}.lock.db`)
  try {
    lock.exec('BEGIN EXCLUSIVE')
  } catch {
    lock.close()
    throw new Error('已有另一个进程在使用该数据库')
  }
  return () => lock.close()
}
