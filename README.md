# EIP-6110: Supply Validator Deposits On-Chain — Simulator

A pure-Python simulator of [EIP-6110](https://eips.ethereum.org/EIPS/eip-6110),
which moves validator deposits into the execution payload as EIP-7685
requests instead of making the consensus layer poll the deposit contract
through `eth1data` voting.

## The idea

Before EIP-6110, the CL learned about deposits only after a supermajority
of validators voted the same `eth1data` — hours of lag and a second,
fragile view of the Eth1 chain. EIP-6110 fixes that: the EL watches the
deposit contract (`0x00000000219ab540356cBB839Cbe05303d7705Fa`), turns every
`DepositEvent` log in a block into a deposit request (type `0x00`), and
appends it to the block's request list. The CL reads deposits straight from
the block and queues them in `pending_deposits` for in-order application.

## What a deposit request looks like

192 bytes, plus the 1-byte `0x00` type prefix:

| Field | Size |
| --- | --- |
| `pubkey` | 48 bytes |
| `withdrawal_credentials` | 32 bytes |
| `amount` | 8 bytes, little-endian, in Gwei |
| `signature` | 96 bytes (BLS) |
| `index` | 8 bytes, little-endian |

## What's simulated

- **`Deposit`** — encode/decode the 192-byte request body, the full
  193-byte EIP-7685 request, and a stable data root.
- **`DepositContract`** — accepts deposits (1 ETH minimum), assigns each
  its index, and keeps the ordered log list.
- **`ExecutionLayer`** — tracks `next_deposit_index` and builds each
  block's deposit requests from new logs, in order, exactly once.
- **`BeaconChain`** — queues a block's requests, drops bad signatures and
  under-minimum amounts, and applies the rest FIFO: unknown pubkeys create
  a validator (activated in the current epoch), known pubkeys get topped
  up. Effective balance is rounded down to whole ETH and capped at 32 ETH
  (2048 ETH for `0x02` compounding credentials, EIP-7251).

BLS signature verification is a stub (a zero signature is invalid, anything
else passes) — real verification needs BLS12-381, which is out of scope for
a dependency-free simulator.

## Run it

```bash
python3 eip6110.py --demo   # contract -> EL requests -> CL state walkthrough
python3 eip6110.py --test   # doctests
```

No third-party dependencies — standard library only.
