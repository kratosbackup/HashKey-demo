// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// 普通 ERC-20（无 EIP-3009），可切换各种故障，用于复现 A1 审计中的问题。
contract PlainToken {
    enum Mode { Normal, TransferReverts, TransferReturnsFalse, BalanceReverts }

    uint8 public constant decimals = 18;
    Mode public mode;
    mapping(address => uint256) private _balances;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function setMode(Mode m) external { mode = m; }

    function balanceOf(address a) external view returns (uint256) {
        require(mode != Mode.BalanceReverts, "balance unavailable");
        return _balances[a];
    }

    function mint(address to, uint256 value) external {
        _balances[to] += value;
        emit Transfer(address(0), to, value);
    }

    /// 只发事件不改余额：模拟虚假充值。
    function fakeTransfer(address to, uint256 value) external { emit Transfer(msg.sender, to, value); }

    function mintTwo(address a, uint256 x, address b, uint256 y) external {
        _balances[a] += x;
        emit Transfer(address(0), a, x);
        _balances[b] += y;
        emit Transfer(address(0), b, y);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        require(mode != Mode.TransferReverts, "paused");
        if (mode == Mode.TransferReturnsFalse) return false;
        _balances[msg.sender] -= value;
        _balances[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }
}

/// 通过合约内部调用付款；可附带一笔会回滚的内部付款。
contract Disperser {
    function pay(address payable to) external payable {
        (bool ok, ) = to.call{value: msg.value}("");
        require(ok);
    }

    function payAndRevertInner(address payable to) external payable {
        try this.failingPay{value: msg.value / 2}(to) { revert("unreachable"); } catch {}
        (bool ok, ) = to.call{value: msg.value / 2}("");
        require(ok);
    }

    function failingPay(address payable to) external payable {
        (bool ok, ) = to.call{value: msg.value}("");
        require(ok);
        revert("inner failure");
    }
}

/// 构造时自毁，把余额强制打给目标地址。
contract ForceSend {
    constructor(address payable to) payable { selfdestruct(to); }
}

/// 模拟 OP Stack GasPriceOracle，L1 费用高达 0.5 ETH。
contract ExpensiveL1Oracle {
    function getL1Fee(bytes calldata) external pure returns (uint256) { return 0.5 ether; }
}
