"""EIP-6110: supply validator deposits on-chain — simulator in pure Python.

Before EIP-6110 the consensus layer polled the Eth1 deposit contract through
``eth1data`` voting: the CL kept its own deposit-contract Merkle root and only
learned about deposits once a supermajority of validators voted the same
``eth1data`` in.  That made deposits slow (hours of voting lag) and fragile
(the CL had to re-implement the Eth1 chain's view of the contract).

EIP-6110 moves deposits into the execution payload itself.  The EL watches
the deposit contract (``0x00000000219ab540356cBB839Cbe05303d7705Fa``), turns
every ``DepositEvent`` log in a block into a *deposit request* (EIP-7685
request type ``0x00``) and appends it to the block's request list.  The CL
then reads deposits straight from the block it is processing — no voting,
no separate Eth1 follow distance — and queues them in ``pending_deposits``
for in-order application.

A deposit request is 192 bytes (plus the 1-byte ``0x00`` type prefix)::

    pubkey                  48 bytes
    withdrawal_credentials  32 bytes
    amount                  8 bytes, little-endian, in Gwei
    signature               96 bytes (BLS)
    index                   8 bytes, little-endian

This module simulates the whole path — contract, EL request extraction,
and CL deposit application — with exact integer math and no dependencies.
BLS signature verification is a stub (a real verifier needs BLS12-381);
everything else follows the spec.

Run ``python3 eip6110.py --demo`` for a walkthrough, or
``python3 eip6110.py --test`` to run the doctests.
"""

from __future__ import annotations

import argparse
import hashlib
from collections import deque

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DEPOSIT_CONTRACT_ADDRESS = "0x00000000219ab540356cBB839Cbe05303d7705Fa"

#: EIP-7685 request type for deposits.
DEPOSIT_REQUEST_TYPE = 0x00

#: Field sizes of a deposit request body, in bytes.
PUBKEY_BYTES = 48
WITHDRAWAL_CREDENTIALS_BYTES = 32
AMOUNT_BYTES = 8
SIGNATURE_BYTES = 96
INDEX_BYTES = 8

#: Total size of one deposit request body (without the type prefix).
DEPOSIT_BYTES = (
    PUBKEY_BYTES
    + WITHDRAWAL_CREDENTIALS_BYTES
    + AMOUNT_BYTES
    + SIGNATURE_BYTES
    + INDEX_BYTES
)  # 192

#: 1 ETH, in Gwei — the minimum deposit the contract accepts.
MIN_DEPOSIT_GWEI = 1_000_000_000

#: Maximum effective balance for a 0x00/0x01-credential validator (32 ETH).
MAX_EFFECTIVE_BALANCE_GWEI = 32_000_000_000

#: Maximum effective balance for a 0x02 compounding-credential validator
#: (EIP-7251, 2048 ETH).
MAX_EFFECTIVE_BALANCE_COMPOUNDING_GWEI = 2_048_000_000_000

#: Gwei per ETH.
GWEI_PER_ETH = 1_000_000_000


def gwei_to_eth(gwei: int) -> float:
    """Convert Gwei to ETH (float, for display only)."""
    return gwei / GWEI_PER_ETH


# ---------------------------------------------------------------------------
# Deposit
# ---------------------------------------------------------------------------


class Deposit:
    """One validator deposit, exactly as it appears in an EIP-6110 request.

    >>> d = Deposit(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31,
    ...             32 * GWEI_PER_ETH, b"\\x22" * 96, 7)
    >>> d.index
    7
    >>> len(d.to_bytes())
    192
    >>> Deposit.from_bytes(d.to_bytes()) == d
    True
    """

    def __init__(self, pubkey, withdrawal_credentials, amount, signature, index):
        if len(pubkey) != PUBKEY_BYTES:
            raise ValueError("pubkey must be 48 bytes")
        if len(withdrawal_credentials) != WITHDRAWAL_CREDENTIALS_BYTES:
            raise ValueError("withdrawal_credentials must be 32 bytes")
        if amount < 0:
            raise ValueError("amount must not be negative")
        if len(signature) != SIGNATURE_BYTES:
            raise ValueError("signature must be 96 bytes")
        if index < 0:
            raise ValueError("index must not be negative")
        self.pubkey = bytes(pubkey)
        self.withdrawal_credentials = bytes(withdrawal_credentials)
        self.amount = int(amount)
        self.signature = bytes(signature)
        self.index = int(index)

    def to_bytes(self) -> bytes:
        """The 192-byte request body (no type prefix)."""
        return (
            self.pubkey
            + self.withdrawal_credentials
            + self.amount.to_bytes(AMOUNT_BYTES, "little")
            + self.signature
            + self.index.to_bytes(INDEX_BYTES, "little")
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "Deposit":
        """Decode a 192-byte request body.

        >>> Deposit.from_bytes(b"\\x00" * 191)
        Traceback (most recent call last):
        ...
        ValueError: deposit request body must be 192 bytes
        """
        if len(data) != DEPOSIT_BYTES:
            raise ValueError("deposit request body must be 192 bytes")
        return cls(
            data[0:48],
            data[48:80],
            int.from_bytes(data[80:88], "little"),
            data[88:184],
            int.from_bytes(data[184:192], "little"),
        )

    def data_root(self) -> bytes:
        """Stand-in for the SSZ ``hash_tree_root`` of the DepositData.

        The real root is a Merkleization over the four DepositData fields;
        here SHA-256 over the same 184 bytes is used so the simulator stays
        dependency-free while still giving each deposit a stable identity.

        >>> d = Deposit(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31, 100, b"\\x22" * 96, 0)
        >>> d.data_root().hex() == hashlib.sha256(d.to_bytes()[:184]).hexdigest()
        True
        """
        return hashlib.sha256(self.to_bytes()[:184]).digest()

    def request_bytes(self) -> bytes:
        """The full EIP-7685 request: 1-byte type prefix + 192-byte body.

        >>> d = Deposit(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31, 100, b"\\x22" * 96, 0)
        >>> d.request_bytes()[0]
        0
        >>> len(d.request_bytes())
        193
        """
        return bytes([DEPOSIT_REQUEST_TYPE]) + self.to_bytes()

    def __eq__(self, other):
        return isinstance(other, Deposit) and self.to_bytes() == other.to_bytes()

    def __repr__(self):
        return (
            f"Deposit(pubkey=0x{self.pubkey[:4].hex()}..., "
            f"amount={gwei_to_eth(self.amount)} ETH, index={self.index})"
        )


# ---------------------------------------------------------------------------
# Deposit contract (execution layer)
# ---------------------------------------------------------------------------


class DepositContract:
    """The Eth1 deposit contract, as the EL sees it.

    Every ``deposit()`` call emits a log (``DepositEvent``) and bumps the
    deposit count; the deposit's index is its position in that count, so the
    EL can turn logs into ordered requests without re-scanning history.

    >>> c = DepositContract()
    >>> d = c.deposit(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31, 32 * GWEI_PER_ETH,
    ...               b"\\x22" * 96)
    >>> d.index
    0
    >>> c.deposit_count
    1
    >>> c.deposit(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31, 1, b"\\x22" * 96)
    Traceback (most recent call last):
    ...
    ValueError: deposit below the 1 ETH minimum
    """

    def __init__(self):
        self.deposits: list[Deposit] = []
        self.deposit_count = 0

    def deposit(self, pubkey, withdrawal_credentials, amount, signature) -> Deposit:
        """Accept a deposit, emit its log, return it with its index."""
        if amount < MIN_DEPOSIT_GWEI:
            raise ValueError("deposit below the 1 ETH minimum")
        dep = Deposit(pubkey, withdrawal_credentials, amount, signature,
                      self.deposit_count)
        self.deposits.append(dep)
        self.deposit_count += 1
        return dep

    def logs_since(self, index: int) -> list[Deposit]:
        """Deposit logs from ``index`` onwards, in index order."""
        return [d for d in self.deposits if d.index >= index]


# ---------------------------------------------------------------------------
# Execution layer: turn logs into EIP-7685 requests
# ---------------------------------------------------------------------------


class ExecutionLayer:
    """The EL side of EIP-6110: build a block's deposit requests.

    The EL keeps ``next_deposit_index`` — the index of the first deposit it
    has not yet included — and, for each block, converts every new deposit
    log into a request.  Requests keep log order, so the CL sees deposits in
    exactly the order they hit the contract.

    >>> contract = DepositContract()
    >>> el = ExecutionLayer(contract)
    >>> contract.deposit(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31,
    ...                  32 * GWEI_PER_ETH, b"\\x22" * 96)
    Deposit(pubkey=0x11111111..., amount=32.0 ETH, index=0)
    >>> reqs = el.build_block_requests()
    >>> len(reqs)
    1
    >>> reqs[0][0], len(reqs[0])
    (0, 193)
    >>> el.build_block_requests()
    []
    """

    def __init__(self, contract: DepositContract):
        self.contract = contract
        self.next_deposit_index = 0

    def build_block_requests(self) -> list[bytes]:
        """Deposit requests for the next block (empty when nothing is new)."""
        new_logs = self.contract.logs_since(self.next_deposit_index)
        requests = [d.request_bytes() for d in new_logs]
        self.next_deposit_index += len(new_logs)
        return requests


def parse_requests(requests: list[bytes]) -> list[Deposit]:
    """Decode a block's request list back into deposits.

    Only type ``0x00`` requests are deposits; anything else is rejected so a
    malformed list fails loudly instead of silently dropping data.

    >>> d = Deposit(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31, 100, b"\\x22" * 96, 3)
    >>> parse_requests([d.request_bytes()]) == [d]
    True
    >>> parse_requests([b"\\x01" + b"\\x00" * 192])
    Traceback (most recent call last):
    ...
    ValueError: unexpected request type 0x01 in deposit list
    """
    out = []
    for req in requests:
        if not req or req[0] != DEPOSIT_REQUEST_TYPE:
            raise ValueError(
                f"unexpected request type 0x{req[0]:02x} in deposit list"
                if req else "empty request in deposit list"
            )
        out.append(Deposit.from_bytes(req[1:]))
    return out


# ---------------------------------------------------------------------------
# Consensus layer: apply deposits
# ---------------------------------------------------------------------------


def verify_signature_stub(deposit: Deposit) -> bool:
    """Placeholder BLS check: a zero signature is invalid, anything else ok.

    Real verification needs BLS12-381 (``bls.Verify`` over the deposit
    signing root); the stub keeps the simulator dependency-free while still
    catching the degenerate case.
    """
    return deposit.signature != b"\x00" * SIGNATURE_BYTES


class Validator:
    """A CL validator created (or topped up) by a deposit."""

    def __init__(self, pubkey, withdrawal_credentials, balance):
        self.pubkey = pubkey
        self.withdrawal_credentials = withdrawal_credentials
        self.balance = balance
        self.effective_balance = 0
        self.activation_epoch = None
        self._refresh_effective_balance()

    @property
    def is_compounding(self) -> bool:
        """0x02 withdrawal credentials (EIP-7251) raise the balance cap."""
        return self.withdrawal_credentials[0] == 0x02

    def _refresh_effective_balance(self):
        cap = (MAX_EFFECTIVE_BALANCE_COMPOUNDING_GWEI if self.is_compounding
               else MAX_EFFECTIVE_BALANCE_GWEI)
        # Effective balance is rounded down to whole ETH, capped at the max.
        self.effective_balance = min(
            (self.balance // GWEI_PER_ETH) * GWEI_PER_ETH, cap)

    def top_up(self, amount: int):
        self.balance += amount
        self._refresh_effective_balance()

    def __repr__(self):
        return (f"Validator(pubkey=0x{self.pubkey[:4].hex()}..., "
                f"balance={gwei_to_eth(self.balance)} ETH, "
                f"effective={gwei_to_eth(self.effective_balance)} ETH)")


class BeaconChain:
    """The CL side of EIP-6110: queue deposits, apply them in order.

    A block's requests land in ``pending_deposits``; each epoch the chain
    applies them FIFO.  A deposit for an unknown pubkey (with a valid
    signature) creates a validator; a deposit for a known pubkey tops it up.
    Bad signatures and under-minimum amounts are dropped, never queued.

    >>> chain = BeaconChain()
    >>> d = Deposit(b"\\x11" * 48, b"\\x01" + b"\\x00" * 31,
    ...             32 * GWEI_PER_ETH, b"\\x22" * 96, 0)
    >>> chain.process_block_requests([d.request_bytes()])
    1
    >>> chain.apply_pending_deposits()
    1
    >>> v = chain.validators[d.pubkey]
    >>> v.balance == 32 * GWEI_PER_ETH and v.activation_epoch == 0
    True
    >>> bad = Deposit(b"\\x33" * 48, b"\\x01" + b"\\x00" * 31,
    ...               32 * GWEI_PER_ETH, b"\\x00" * 96, 1)
    >>> chain.process_block_requests([bad.request_bytes()])
    0
    """

    def __init__(self, epoch: int = 0):
        self.epoch = epoch
        self.validators: dict[bytes, Validator] = {}
        self.pending_deposits: deque[Deposit] = deque()
        self.applied: list[Deposit] = []
        self.dropped: list[Deposit] = []

    def process_block_requests(self, requests: list[bytes]) -> int:
        """Queue a block's deposit requests. Returns how many were queued."""
        queued = 0
        for dep in parse_requests(requests):
            if not verify_signature_stub(dep):
                self.dropped.append(dep)
                continue
            if dep.amount < MIN_DEPOSIT_GWEI:
                self.dropped.append(dep)
                continue
            self.pending_deposits.append(dep)
            queued += 1
        return queued

    def apply_pending_deposits(self, max_per_epoch: int | None = None) -> int:
        """Apply queued deposits FIFO. Returns how many were applied."""
        applied = 0
        while self.pending_deposits and (
                max_per_epoch is None or applied < max_per_epoch):
            dep = self.pending_deposits.popleft()
            validator = self.validators.get(dep.pubkey)
            if validator is None:
                validator = Validator(dep.pubkey,
                                      dep.withdrawal_credentials, dep.amount)
                validator.activation_epoch = self.epoch
                self.validators[dep.pubkey] = validator
            else:
                validator.top_up(dep.amount)
            self.applied.append(dep)
            applied += 1
        return applied

    def advance_epoch(self):
        """Move to the next epoch, applying everything still pending."""
        self.apply_pending_deposits()
        self.epoch += 1


# ---------------------------------------------------------------------------
# Demo / CLI
# ---------------------------------------------------------------------------


def demo():
    """Walk through deposits flowing contract -> EL requests -> CL state."""
    contract = DepositContract()
    el = ExecutionLayer(contract)
    chain = BeaconChain()

    alice = b"\xaa" * 48
    bob = b"\xbb" * 48
    wc = b"\x01" + b"\x00" * 31
    sig = b"\x99" * 96

    print("Block N: two deposits hit the contract")
    contract.deposit(alice, wc, 32 * GWEI_PER_ETH, sig)
    contract.deposit(bob, wc, 16 * GWEI_PER_ETH, sig)
    requests = el.build_block_requests()
    print(f"  EL emits {len(requests)} deposit requests "
          f"({len(requests[0])} bytes each, type 0x00)")
    print(f"  CL queues {chain.process_block_requests(requests)} deposits")
    chain.advance_epoch()
    for v in chain.validators.values():
        print(f"  {v}")

    print("Block N+1: Alice tops up by 16 ETH")
    contract.deposit(alice, wc, 16 * GWEI_PER_ETH, sig)
    requests = el.build_block_requests()
    chain.process_block_requests(requests)
    chain.advance_epoch()
    print(f"  Alice now holds "
          f"{gwei_to_eth(chain.validators[alice].balance)} ETH "
          f"(effective {gwei_to_eth(chain.validators[alice].effective_balance)} ETH — "
          f"capped at 32)")
    print(f"  Epoch {chain.epoch}, {len(chain.applied)} deposits applied, "
          f"{len(chain.dropped)} dropped")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--demo", action="store_true", help="run the demo")
    parser.add_argument("--test", action="store_true", help="run doctests")
    args = parser.parse_args()
    if args.test:
        import doctest
        result = doctest.testmod(verbose=False)
        print(f"{result.attempted} doctests, {result.failed} failed")
        raise SystemExit(1 if result.failed else 0)
    demo()


if __name__ == "__main__":
    main()
