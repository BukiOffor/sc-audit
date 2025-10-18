# AUDIT REPORT

---

# 1) **Unchecked ERC20 return values / unsafe token interactions (use of raw `transfer`/`transferFrom`)**

**What the issue is**

The contract calls `depositToken.transferFrom(...)` and `depositToken.transfer(...)` and assumes they succeed. Many tokens are non-standard: they either (a) return `false` on failure instead of reverting, or (b) are fee-on-transfer/deflationary, or (c) are malicious token contracts that misbehave. The contract does **not** check return values or use SafeERC20 wrappers.

**Attack scenario**

* A malicious token implements `transferFrom` to return `false` (not revert). `deposit()` updates `userShares` and `totalShares` **before** calling `transferFrom`. Because the call returns `false`, the vault receives no tokens, but the shares were minted. The user now has shares that correspond to no underlying tokens (or the vault's accounting is inconsistent). The vault or other users can lose funds or become unable to withdraw correctly.
* Alternatively a fee-on-transfer token deducts a fee during `transferFrom`. Shares were minted based on `amount`, but the vault receives `amount - fee`. Owners get shortchanged; later withdrawals will break accounting and may lock funds.

**Recommended fix**
Use OpenZeppelin `SafeERC20` (`safeTransfer`, `safeTransferFrom`) which handles return-value and non-standard tokens. Also **measure actual received tokens** (balance before/after) to support fee-on-transfer tokens.


# 2) **Incorrect order of operations in `deposit` — effects-before-interaction (reentrancy / ERC777 hooks / bad accounting)**

**What the issue is**

`deposit()` updates `userShares` and `totalShares` **before** calling `depositToken.transferFrom(...)`. If `depositToken` is an ERC777-style token with `tokensReceived` hooks (which call the receiver contract when tokens arrive), those hooks will execute the vault's code during `transferFrom` — potentially reentering the vault while its state is inconsistent. Also, as noted in #1, if `transferFrom` fails silently, state is inconsistent.

**Attack scenario**
A malicious token implements ERC777 hooks so that when `transferFrom` sends tokens to the vault, the token contract calls `tokensReceived` on the vault; the hook reenters the vault and calls `withdraw` or `emergencyWithdraw` before `deposit` finishes. Because `userShares` was already increased, the attacker can withdraw newly created shares before the tokens are fully accounted for (or withdraw other users' funds), causing loss.

**Recommended fix**
Follow the Checks-Effects-Interactions pattern: perform external token transfer **first**, then compute and update shares based on the **actual** amount received. Also add a `nonReentrant` guard for `deposit`, `withdraw`, `emergencyWithdraw` (OpenZeppelin `ReentrancyGuard`).

---

# 3) **Zero-share / rounding bug: small deposits can mint zero shares and lock funds**

**What the issue is**

When `totalShares > 0` the contract computes `shares = (amount * totalShares) / vaultBalance`. Integer division means `shares` can be zero for small `amount` relative to `vaultBalance`. The contract then increases `userShares` by `shares` (0) but still transfers tokens into the vault. The depositor receives no shares and cannot later withdraw those tokens (they're effectively stuck).

**Attack / loss scenario**
A user deposits a small amount and `shares` is rounded to 0. They have `userShares == 0` and thus cannot withdraw. Funds stuck in vault forever (or until somebody with shares withdraws and the accounting changes).

**Recommended fix**
Compute `shares` from **actualReceived** (see #1 & #2). Require `shares > 0` (revert if too small), or use a higher-precision accounting (scaling factor), or mint shares proportionally using a chosen decimals/scale to avoid integer rounding to zero.

Example guard:

```solidity
shares = (actualReceived * totalShares) / vaultBalanceBefore;
require(shares > 0 || totalShares == 0, "Deposit too small");
```

or use a `SCALING = 1e18` approach for precision when mapping assets ↔ shares.

---

# 4) **No reentrancy protection / reliance on token behavior alone**

**What the issue is**
The contract has no `nonReentrant` guard. Even with Checks-Effects-Interactions, complex interactions and exotic tokens (ERC777 or malicious ERC20) could find unexpected reentrancy windows. CompoundRewards is public and may be called at arbitrary times.

**Attack scenario**
A malicious token with hooks could force reentrancy during `deposit` or other functions, possibly interacting with `compoundRewards` and changing vault state mid-update. Even if the immediate exploits are limited, it's a major risk.

**Recommended fix**
Use OpenZeppelin `ReentrancyGuard` and add `nonReentrant` to `deposit`, `withdraw`, `emergencyWithdraw`, and possibly `compoundRewards`. Also minimize external calls from functions that modify critical state.

---

# 5) **`compoundRewards` using `vaultBalance` to compute `rewards` without adding tokens — potential accounting mismatch and flashloan manipulation**

**What the issue is**
`compoundRewards` bases reward amount on `vaultBalance` and `timeElapsed` but never actually credits `rewards` into the vault. If later code depends on the `rewards` calculation, the absence of real token minting/transfer will produce inconsistencies. A flash-loan style attacker could temporarily inflate vaultBalance (send tokens to vault) right before `compoundRewards` is called (if it ever transfers/mints based on that value) to get abnormal rewards.

**Recommended fix**

* Implement reward generation correctly: either pull yield from an external source or actually mint/transfer reward tokens into `address(this)` before updating accounting.
* Or compute rewards in terms of increasing a `pricePerShare` (without token transfer) only if that reflects actual value. Never change `lastRewardTime` without corresponding asset changes.

---