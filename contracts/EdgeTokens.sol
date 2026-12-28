// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// 异常 ERC-20 夹具，仅供本地测试。所有异常行为都可切换，铸币不设权限，严禁部署到公共网络。
contract EdgeToken {
    enum Behavior { Normal, Revert, GasGrief, FeeOnTransfer, ReturnFalse }

    uint8 public constant decimals = 18;
    Behavior public behavior;
    /// 为真时：预演（eth_call / estimateGas 的 gasprice 为 0）表现正常，真正上链才切换成 behavior。
    bool public onlyOnChain;
    uint256 public feeBps = 5_000;
    /// 余额以份额记账，rebase 只改变倍数。
    uint256 public multiplier = 1e18;
    string private _name = "Edge Token";
    string private _symbol = "EDGE";
    mapping(address => uint256) private _shares;
    mapping(uint256 => uint256) private _sink;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function setBehavior(Behavior b, bool chainOnly) external { behavior = b; onlyOnChain = chainOnly; }
    function setFeeBps(uint256 bps) external { feeBps = bps; }
    function rebase(uint256 numerator, uint256 denominator) external { multiplier = multiplier * numerator / denominator; }

    /// 元数据也是不可信输入：名称和符号可以写进任何文字。
    function setMetadata(string calldata n, string calldata s) external { _name = n; _symbol = s; }
    function name() external view returns (string memory) { return _name; }
    function symbol() external view returns (string memory) { return _symbol; }

    function balanceOf(address a) public view returns (uint256) { return _shares[a] * multiplier / 1e18; }

    function mint(address to, uint256 value) external {
        _shares[to] += value * 1e18 / multiplier;
        emit Transfer(address(0), to, value);
    }

    function transfer(address to, uint256 value) external returns (bool) {
        Behavior b = onlyOnChain && tx.gasprice == 0 ? Behavior.Normal : behavior;
        require(b != Behavior.Revert, "transfer disabled");
        if (b == Behavior.GasGrief) for (uint256 i; ; ++i) _sink[i] = i + 1;
        if (b == Behavior.ReturnFalse) return false;
        uint256 fee = b == Behavior.FeeOnTransfer ? value * feeBps / 10_000 : 0;
        _shares[msg.sender] -= value * 1e18 / multiplier;
        _shares[to] += (value - fee) * 1e18 / multiplier;
        emit Transfer(msg.sender, to, value - fee);
        if (fee > 0) emit Transfer(msg.sender, address(0), fee);
        return true;
    }
}
