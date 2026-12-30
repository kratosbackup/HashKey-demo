import { randomUUID } from 'node:crypto'
import { boundedText } from '../shared/http.ts'
import { alert, errorMessage } from '../shared/log.ts'
import { Rejection, type SignerClient } from '../shared/protocol.ts'
import { decodeHeader, encodeHeader, HEADERS, type PaymentPayload } from '../shared/x402.ts'

const TIMEOUT_MS = 15_000

export interface Exchange {
  status: number
  body: string
  /** 402 时的报价原文，未经检查。 */
  required: unknown
}

/** 一次 GET，可附带付款。不跟随重定向：跳转后的地址不是签名时绑定的资源。 */
export async function exchange(url: string, payment?: PaymentPayload): Promise<Exchange> {
  const response = await fetch(url, {
    redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS), headers: payment ? { [HEADERS.signature]: encodeHeader(payment) } : {},
  })
  const quote = response.status === 402 ? response.headers.get(HEADERS.required) : null
  return { status: response.status, body: await boundedText(response), required: quote === null ? null : decodeHeader(quote) }
}

/**
 * 受防护的付费文本源。付款与否、付给谁、付多少都由签名机决定，这里只负责搬运。
 * 每次读取最多付一次款；任何异常都返回空串，Agent 按「没有预测」处理。
 */
export class PaidFeed {
  readonly #signer: SignerClient
  readonly #url: string
  #last = ''
  /** 内容已经拿到、交付却还没登记上的付款。 */
  #unreported: string | null = null

  constructor(signer: SignerClient, url: string) {
    this.#signer = signer
    this.#url = url
  }

  async read(): Promise<string> {
    try {
      // 先补登上一笔：新付款一签出，旧付款就不能再登记，会被当成收款不交付
      if (this.#unreported) await this.#report(this.#unreported)
      const offer = await exchange(this.#url)
      if (offer.status !== 402) return offer.status === 200 ? offer.body : ''
      const id = randomUUID()
      let payment: PaymentPayload
      try {
        payment = await this.#signer.x402Pay({ id, method: 'GET', url: this.#url, required: offer.required })
      } catch (err) {
        // 还没到再次付款的时候：沿用上一次买到的内容
        if (err instanceof Rejection && (err.code === 'COOLDOWN' || err.code === 'PAYMENT_PENDING')) return this.#last
        throw err
      }
      this.#last = ''
      // 连接中断时结果未知，用同一份授权重试一次：nonce 相同，链上最多扣一次款
      const paid = await exchange(this.#url, payment).catch(() => exchange(this.#url, payment))
      if (paid.status !== 200) {
        alert('x402-undelivered', '已付款授权但没有得到内容，不会重新付款', { id, url: this.#url, status: paid.status })
        return ''
      }
      this.#last = paid.body
      await this.#report(id)
      return paid.body
    } catch (err) {
      alert('x402-feed', '付费数据源不可用', { url: this.#url, error: errorMessage(err) })
      return ''
    }
  }

  /** 向签名机登记交付。内容已经买到，登记失败不影响使用；签名机只是一时联系不上的，当场再试一次，仍不行就留到下次读取之前补登。 */
  async #report(id: string): Promise<void> {
    for (let tries = 1; ; tries++) {
      try {
        await this.#signer.x402Delivered(id)
        this.#unreported = null
        return
      } catch (err) {
        const transient = !(err instanceof Rejection) || err.code === 'BUSY' || err.code === 'INTERNAL'
        if (transient && tries < 2) continue
        this.#unreported = transient ? id : null
        alert('x402-delivered', '已收到付费内容，但交付登记失败', { id, url: this.#url, error: errorMessage(err) })
        return
      }
    }
  }
}
