import { createRequire } from 'node:module'
import type { Hex } from 'viem'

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

export const BYTE_LENGTH_ORACLE_SOL = `
pragma solidity ^0.8.20;
contract ByteLengthOracle {
    uint256 public constant L1_BASE_FEE = 100 gwei;
    function getL1Fee(bytes calldata data) external pure returns (uint256) {
        uint256 gas;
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
