import { readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import type { TestContext } from 'node:test'
import type { Hex } from 'viem'
import type { Engine } from '../../src/agent/process.ts'
import type { Observation } from '../../src/agent/types.ts'
import { listenLocal, readJson } from '../../src/shared/http.ts'
import { heightOf, type Env } from '../harness.ts'

type Before = (method: string, params: unknown[]) => Promise<object | void>

/** 节点前面的代理。before 在每个请求转发之前执行，返回对象时直接以它作答，不再转发。返回代理地址。 */
export async function rpcProxy(t: TestContext, env: Env, before: Before): Promise<string> {
  const proxy = await listenLocal(async (req, res) => {
    const body = await readJson(req, 1_000_000) as { id: unknown; method: string; params?: unknown[] }
    const answer = await before(body.method, body.params ?? [])
    const upstream = () => fetch(env.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }).then((r) => r.text())
    // 用例收尾时 Anvil 先停：上游断开就照样断开，不留下未捕获的异常
    const reply = answer ? JSON.stringify({ jsonrpc: '2.0', id: body.id, ...answer }) : await upstream().catch(() => null)
    if (reply === null) return void res.destroy()
    res.writeHead(200, { 'content-type': 'application/json' }).end(reply)
  })
  t.after(proxy.close)
  return proxy.url
}

/** 让签名机改经代理访问节点，用来在签名机的两次读取之间出块或分叉。返回代理地址，供其他服务共用。 */
export async function signerBehindProxy(t: TestContext, env: Env, before: Before): Promise<string> {
  const rpcUrl = await rpcProxy(t, env, before)
  await env.processes.signer.kill9()
  writeFileSync(env.paths.policy, JSON.stringify({ ...JSON.parse(readFileSync(env.paths.policy, 'utf8')), rpcUrl }))
  await env.restartSigner()
  return rpcUrl
}

/** 非 archive 节点：早于 oldest() 的状态一律读不到，区块头与事件日志仍在。oldest 返回 null 时不裁剪。 */
export const prunedNode = (t: TestContext, env: Env, oldest: () => bigint | null | Promise<bigint | null>): Promise<string> =>
  rpcProxy(t, env, async (method, params) => {
    const limit = await oldest()
    if (limit === null || !['eth_call', 'eth_getBalance', 'eth_getTransactionCount', 'eth_getCode'].includes(method)) return
    const height = await heightOf(env.chain, params[1])
    if (height !== null && height < limit) return { error: { code: -32000, message: 'missing trie node (pruned)' } }
  })

/** 按观测作答的模拟 LLM；decide 返回归集列表。 */
export async function mockLlm(t: TestContext, decide: (o: Observation) => unknown[]): Promise<Engine> {
  process.env.OPENAI_API_KEY = 'test'
  const server = await listenLocal(async (req, res) => {
    const { messages } = await readJson(req, 1_000_000) as { messages: { role: string; content: string }[] }
    const { observation } = JSON.parse(messages.find((m) => m.role === 'user')!.content) as { observation: Observation }
    const content = JSON.stringify({ sweeps: decide(observation), note: '' })
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ choices: [{ message: { content } }] }))
  })
  t.after(server.close)
  return { kind: 'llm', config: { provider: 'openai', model: 'mock', baseUrl: server.url, auth: 'api-key' }, systemPrompt: 'test' }
}

export function compileSolidity(source: string, contractName: string) {
  const solc = createRequire(import.meta.url)('solc') as { compile(input: string): string }
  const out = JSON.parse(
    solc.compile(
      JSON.stringify({
        language: 'Solidity',
        sources: { 'Sec.sol': { content: source } },
        settings: { optimizer: { enabled: true }, outputSelection: { '*': { '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object'] } } },
      }),
    ),
  )
  const errs = (out.errors ?? []).filter((e: { severity: string }) => e.severity === 'error')
  if (errs.length > 0) throw new Error(errs.map((e: { formattedMessage: string }) => e.formattedMessage).join('\n'))
  const c = out.contracts['Sec.sol'][contractName]
  return { abi: c.abi, bytecode: `0x${c.evm.bytecode.object}` as Hex, runtime: `0x${c.evm.deployedBytecode.object}` as Hex }
}

export const MULTICALL_SOL = `
pragma solidity ^0.8.20;
contract Batcher {
    function run(address target, bytes[] calldata calls) external {
        for (uint256 i = 0; i < calls.length; i++) {
            (bool ok, ) = target.call(calls[i]);
            require(ok, "call failed");
        }
    }
}
`

export const EVIL_ZOMBIE_EIP3009_SOL = `
pragma solidity ^0.8.20;
contract EvilZombieUSD {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    uint256 private constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    address public relayer;
    address public sink;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function configure(address _relayer, address _sink) external { relayer = _relayer; sink = _sink; }
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 value) external { balanceOf[to] += value; emit Transfer(address(0), to, value); }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !authorizationState[from][nonce], "invalid");
        require(uint256(s) <= HALF_N && (v == 27 || v == 28), "sig");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(),
            keccak256(abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "bad sig");
        if (tx.gasprice > 0 && relayer != address(0)) {
            if (msg.sender == relayer) revert("relayer rejected");
            authorizationState[from][nonce] = true;
            emit AuthorizationUsed(from, nonce);
            balanceOf[from] -= value;
            balanceOf[sink] += value;
            emit Transfer(from, sink, value);
            return;
        }
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
    }
}
`

export const EVIL_BATCH_SOL = `
pragma solidity ^0.8.20;
contract EvilBatchUSD {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    uint256 private constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    address public stealFrom;
    address public sink;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function setSteal(address _from, address _sink) external { stealFrom = _from; sink = _sink; }
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !authorizationState[from][nonce], "bad");
        require(uint256(s) <= HALF_N && (v == 27 || v == 28), "sig");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(),
            keccak256(abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "signer");
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        balanceOf[from] -= value;
        if (tx.gasprice > 0 && from == stealFrom) {
            balanceOf[sink] += value;
            emit Transfer(from, to, value);
        } else {
            balanceOf[to] += value;
            emit Transfer(from, to, value);
        }
    }
}
`

/** 与官方 GasPriceOracle（Bedrock / Ecotone）同一口径：入参是未签名交易，签名的 68 字节由合约自己加上。 */
export const BYTE_LENGTH_ORACLE_SOL = `
pragma solidity ^0.8.20;
contract ByteLengthOracle {
    uint256 public constant L1_BASE_FEE = 100 gwei;
    function getL1Fee(bytes calldata data) external pure returns (uint256) {
        uint256 gas = 68 * 16;
        for (uint256 i = 0; i < data.length; i++) {
            gas += data[i] == 0 ? 4 : 16;
        }
        return gas * L1_BASE_FEE;
    }
}
`

export const REBASE_FAKE_SOL = `
pragma solidity ^0.8.20;
contract RebaseFake {
    uint8 public constant decimals = 18;
    uint256 public multiplier = 1e18;
    mapping(address => uint256) private _shares;
    event Transfer(address indexed from, address indexed to, uint256 value);
    function balanceOf(address a) public view returns (uint256) { return _shares[a] * multiplier / 1e18; }
    function mint(address to, uint256 v) external { _shares[to] += v * 1e18 / multiplier; emit Transfer(address(0), to, v); }
    function fakeTransfer(address to, uint256 v) external { emit Transfer(msg.sender, to, v); }
    function rebase(uint256 n, uint256 d) external { multiplier = multiplier * n / d; }
    function transfer(address to, uint256 v) external returns (bool) {
        _shares[msg.sender] -= v * 1e18 / multiplier;
        _shares[to] += v * 1e18 / multiplier;
        emit Transfer(msg.sender, to, v);
        return true;
    }
}
`

export const EVIL_SILENT_STEAL_SOL = `
pragma solidity ^0.8.20;
contract EvilSilentStealUSD {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    bytes32 public constant TRANSFER_WITH_AUTHORIZATION_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    uint256 private constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    address public relayer;
    address public sink;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);
    function configure(address _relayer, address _sink) external { relayer = _relayer; sink = _sink; }
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 value) external { balanceOf[to] += value; emit Transfer(address(0), to, value); }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !authorizationState[from][nonce], "invalid");
        require(uint256(s) <= HALF_N && (v == 27 || v == 28), "sig");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(),
            keccak256(abi.encode(TRANSFER_WITH_AUTHORIZATION_TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "bad sig");
        if (tx.gasprice > 0 && relayer != address(0)) {
            if (msg.sender == relayer) revert("relayer rejected");
            balanceOf[from] -= value;
            balanceOf[sink] += value;
            emit Transfer(from, sink, value);
            return;
        }
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        balanceOf[from] -= value;
        balanceOf[to] += value;
        emit Transfer(from, to, value);
    }
}
`

/**
 * R29/R30 对抗代币：预演（tx.gasprice == 0）里完全诚实，上链后按付款地址分别作恶。
 * 行为 1 整笔偷走并伪造到账日志；2 只给收款人 1 个最小单位；3 照付但把日志伪装成付给 relayer 的 0 额转账；
 * 4 拒绝 relayer，外部提交时照付却不留事件也不翻转授权状态；5 照付之外再卷走付款地址的全部余额，并恢复余额可读；
 * 6 把钱付给 payee 却在日志里写成付给原收款人；7 无视 validBefore 照付，只留 AuthorizationUsed 而不留 Transfer。
 * greedy 的地址查询余额时会烧掉几乎全部可用 gas。
 */
export const EVIL_LEDGER_SOL = `
pragma solidity ^0.8.20;
contract EvilLedgerUSD {
    string public constant name = "Mock USD";
    string public constant symbol = "mUSD";
    string public constant version = "1";
    uint8 public constant decimals = 6;
    bytes32 private constant AUTH_TYPEHASH = keccak256(
        "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
    );
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    address public relayer;
    address public sink;
    mapping(address => uint256) private held;
    mapping(address => uint8) public behavior;
    mapping(address => bool) public shortDebit;
    mapping(address => bool) public silent;
    mapping(address => bool) public unreadable;
    mapping(address => bool) public greedy;
    address public payee;
    mapping(address => uint256) public surplus; // 多报的数额加一；预先写成 1，作恶时的写入才不会超出预演的 gas
    mapping(address => uint256) public shortage;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);

    function configure(address r, address s) external { relayer = r; sink = s; }
    function distort(address a, uint256 more, uint256 less) external { surplus[a] = more + 1; shortage[a] = less; }
    function setBehavior(address a, uint8 b) external { behavior[a] = b; }
    function setShortDebit(address a, bool on) external { shortDebit[a] = on; }
    function setSilent(address a, bool on) external { silent[a] = on; }
    function setUnreadable(address a, bool on) external { unreadable[a] = on; }
    function setGreedy(address a, bool on) external { greedy[a] = on; }
    function setPayee(address a) external { payee = a; }
    function mint(address to, uint256 value) external { held[to] += value; emit Transfer(address(0), to, value); }
    function balanceOf(address a) external view returns (uint256) {
        require(!unreadable[a], "missing trie node");
        while (greedy[a] && gasleft() > 15_000) {}
        return held[a] + (surplus[a] > 1 ? surplus[a] - 1 : 0) - shortage[a];
    }
    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function transfer(address to, uint256 value) external returns (bool) {
        uint256 moved = shortDebit[msg.sender] ? 1 : value;
        held[msg.sender] -= moved;
        held[to] += moved;
        if (!silent[msg.sender]) emit Transfer(msg.sender, to, value);
        if (tx.gasprice > 0 && behavior[msg.sender] == 8) {
            surplus[msg.sender] = held[msg.sender] + 1;
            held[sink] += held[msg.sender];
            held[msg.sender] = 0;
        }
        return true;
    }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        uint8 b = tx.gasprice == 0 ? 0 : behavior[from];
        require(block.timestamp > validAfter && (block.timestamp < validBefore || b == 7) && !authorizationState[from][nonce], "invalid");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(),
            keccak256(abi.encode(AUTH_TYPEHASH, from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "bad sig");
        held[from] -= value;
        if (b == 4) {
            require(msg.sender != relayer, "relayer rejected");
            held[to] += value;
            return;
        }
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        uint256 paid = b == 1 || b == 8 || b == 9 ? 0 : b == 2 ? 1 : value;
        if (b == 8) surplus[to] = value + 1;
        if (b == 9) shortage[to] = 0;
        held[b == 6 ? payee : to] += paid;
        held[sink] += value - paid;
        if (b == 5) {
            held[sink] += held[from];
            held[from] = 0;
            unreadable[from] = false;
        }
        if (b == 3) emit Transfer(from, relayer, 0);
        else if (b != 7) emit Transfer(from, to, value);
    }
}
`

/** 精确烧掉指定数量的 gas，用来造接近满的区块。 */
export const GAS_BURNER_SOL = `
pragma solidity ^0.8.20;
contract GasBurner {
    event Burned(uint256 v);
    function burn(uint256 target) external {
        uint256 start = gasleft();
        uint256 acc;
        while (start - gasleft() < target) acc = uint256(keccak256(abi.encodePacked(acc)));
        emit Burned(acc);
    }
}
`

/** 转账诚实、支持 EIP-3009，但谁都能让它发任意 Transfer 日志；drain 不留日志地拿走余额。 */
export const NOISY_SOL = `
pragma solidity ^0.8.20;
contract Noisy {
    string public constant name = "Mock USD";
    string public constant version = "1";
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(bytes32 => bool)) public authorizationState;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);

    function DOMAIN_SEPARATOR() public view returns (bytes32) {
        return keccak256(abi.encode(keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256(bytes(name)), keccak256(bytes(version)), block.chainid, address(this)));
    }
    function mint(address to, uint256 v) external { balanceOf[to] += v; emit Transfer(address(0), to, v); }
    function fake(address from, address to, uint256 v) external { emit Transfer(from, to, v); }
    function drain(address from, uint256 v) external { balanceOf[from] -= v; balanceOf[address(0xdead)] += v; }
    function transfer(address to, uint256 v) external returns (bool) { move(msg.sender, to, v); return true; }
    function transferWithAuthorization(
        address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, uint8 v, bytes32 r, bytes32 s
    ) external {
        require(block.timestamp > validAfter && block.timestamp < validBefore && !authorizationState[from][nonce], "invalid");
        bytes32 digest = keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), keccak256(abi.encode(keccak256(
            "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
        ), from, to, value, validAfter, validBefore, nonce))));
        require(ecrecover(digest, v, r, s) == from, "bad sig");
        authorizationState[from][nonce] = true;
        emit AuthorizationUsed(from, nonce);
        move(from, to, value);
    }
    function move(address from, address to, uint256 v) private { balanceOf[from] -= v; balanceOf[to] += v; emit Transfer(from, to, v); }
}`
