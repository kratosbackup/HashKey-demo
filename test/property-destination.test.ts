import assert from 'node:assert/strict'
import { test } from 'node:test'
import { keccak256, stringToHex, zeroAddress, type Address, type Hex } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { authorizationSchema, changeTypedData, checkAuthorization, type DestinationChange } from '../src/shared/destination.ts'
import { Random, seeds } from './fuzz.ts'

const CASES = 150
const account = () => privateKeyToAccount(generatePrivateKey())

for (const seed of seeds(3)) {
  test(`INV-7 冷地址只会因合法的 2-of-3 授权而改变，种子 ${seed}`, async () => {
    const random = new Random(seed)
    const guardians = [account(), account(), account()]
    const outsiders = [account(), account()]
    const deployment = keccak256(stringToHex('this deployment'))
    let current = null as { address: Address; nonce: number } | null
    const counts = { accepted: 0, rejected: 0 }

    for (let i = 0; i < CASES; i++) {
      const next = account()
      const change: DestinationChange = {
        deployment, previousDestination: current?.address ?? zeroAddress, newDestination: next.address, nonce: (current?.nonce ?? 0) + 1, expiresAt: 4_000_000_000,
      }
      // 每个因素独立决定是否破坏，参考结论只由这些因素推出，不看被测代码
      let valid = true
      const corrupt = (p: number, fn: () => void) => {
        if (!random.chance(p)) return
        fn()
        valid = false
      }
      corrupt(0.1, () => (change.deployment = keccak256(stringToHex('other'))))
      corrupt(0.1, () => (change.nonce += random.pick([-1, 1, 5])))
      corrupt(0.1, () => (change.previousDestination = outsiders[0]!.address))
      const signers = Array.from({ length: random.int(1, 3) }, () => random.pick(random.chance(0.12) ? outsiders : guardians))
      if (new Set(signers).size < 2 || signers.some((s) => outsiders.includes(s))) valid = false
      const guardianSignatures = await Promise.all(signers.map((s) => s.signTypedData(changeTypedData(change))))
      let destinationSignature: Hex = await next.signTypedData(changeTypedData(change))
      corrupt(0.1, () => (destinationSignature = guardianSignatures[0]!))
      const presented = { ...change }
      corrupt(0.1, () => (presented.newDestination = outsiders[1]!.address))

      // 与签名机一致：先过协议校验，再过授权校验
      const parsed = authorizationSchema.safeParse({ change: presented, guardianSignatures, destinationSignature })
      const problem: string | null = parsed.success
        ? await checkAuthorization(parsed.data, { deployment, previous: current?.address ?? null, nonce: (current?.nonce ?? 0) + 1, guardians: guardians.map((g) => g.address) })
        : '格式错误'
      assert.equal(problem === null, valid, `INV-7：第 ${i} 例结论错误: ${problem}`)
      if (problem === null) {
        assert.equal(presented.nonce, (current?.nonce ?? 0) + 1)
        current = { address: presented.newDestination, nonce: presented.nonce }
        counts.accepted++
      } else counts.rejected++
    }
    assert.ok(counts.accepted > 10 && counts.rejected > 10, `覆盖不足: ${JSON.stringify(counts)}`)
  })
}
