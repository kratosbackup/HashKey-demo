import { chmodSync, closeSync, existsSync, mkdirSync, openSync } from 'node:fs'
import { dirname } from 'node:path'
import { DatabaseSync } from 'node:sqlite'

type Param = string | number | null
export type Row = Record<string, Param>

export class Database {
  readonly #db: DatabaseSync

  constructor(path: string, schema: string) {
    this.#db = openPrivate(path)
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

/** 打开数据库文件，并确保只有本用户可读写。SQLite 新建的附属文件沿用主文件的权限，旧版本留下的则在这里收紧。 */
function openPrivate(path: string): DatabaseSync {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  closeSync(openSync(path, 'a', 0o600))
  for (const file of ['', '-wal', '-shm', '-journal'].map((suffix) => path + suffix)) if (existsSync(file)) chmodSync(file, 0o600)
  return new DatabaseSync(path)
}

export const META_SCHEMA = 'CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;'

/** 进程互斥锁：由操作系统文件锁实现，kill -9 后自动释放。 */
export function acquireLock(dbPath: string): () => void {
  const lock = openPrivate(`${dbPath}.lock.db`)
  try {
    lock.exec('BEGIN EXCLUSIVE')
  } catch {
    lock.close()
    throw new Error('已有另一个进程在使用该数据库')
  }
  return () => lock.close()
}
