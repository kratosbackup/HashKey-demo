// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// 标准 ERC-20，可暂停、可切换为“失败时返回 false”。
contract TestToken {
    mapping(address => uint256) public balanceOf;
    uint8 public constant decimals = 18;
    bool public paused;
    bool public returnsFalse;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }

    function setPaused(bool v) external { paused = v; }
    function setReturnsFalse(bool v) external { returnsFalse = v; }

    function transfer(address to, uint256 value) external returns (bool) {
        require(!paused, "paused");
        if (returnsFalse) return false;
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }
}

/// USDT 风格：6 位小数，transfer 没有返回值。
contract UsdtLike {
    mapping(address => uint256) public balanceOf;
    uint8 public constant decimals = 6;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function mint(address to, uint256 value) external {
        balanceOf[to] += value;
        emit Transfer(address(0), to, value);
    }

    function transfer(address to, uint256 value) external {
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
    }
}

/// 通过合约内部转账付款（交易所批量提币的常见形式）。
contract Disperser {
    function pay(address payable to) external payable {
        (bool ok, ) = to.call{value: msg.value}("");
        require(ok);
    }
}

/// 模拟 OP Stack GasPriceOracle。
contract L1FeeOracle {
    function getL1Fee(bytes calldata) external pure returns (uint256) { return 1e14; }
}
