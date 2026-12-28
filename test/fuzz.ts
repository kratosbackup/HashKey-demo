/** 可复现的伪随机数（mulberry32）。只用于生成测试操作序列，不用于密钥。 */
export class Random {
  #state: number
  constructor(seed: number) {
    this.#state = seed >>> 0
  }

  next(): number {
    this.#state = (this.#state + 0x6d2b79f5) >>> 0
    let t = this.#state
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }

  /** 闭区间整数。 */
  int(min: number, max: number): number {
    return min + Math.floor(this.next() * (max - min + 1))
  }

  chance(p: number): boolean {
    return this.next() < p
  }

  pick<T>(items: readonly T[]): T {
    return items[this.int(0, items.length - 1)]!
  }

  /** 按权重选一个键。 */
  weighted<K extends string>(weights: Record<K, number>): K {
    const entries = Object.entries(weights) as [K, number][]
    let roll = this.next() * entries.reduce((sum, [, w]) => sum + w, 0)
    for (const [key, w] of entries) if ((roll -= w) < 0) return key
    return entries.at(-1)![0]
  }
}

/** 固定种子保证回归稳定，外加一个随机种子持续扩大覆盖；设置 FUZZ_SEED 时只跑它。 */
export function seeds(fixed: number): number[] {
  if (process.env.FUZZ_SEED) return [Number(process.env.FUZZ_SEED)]
  return [...Array.from({ length: fixed }, (_, i) => i + 1), Math.floor(Math.random() * 2 ** 32)]
}
