# Pool protocol

Anyone can run a pool. A pool pays its miners directly in the blocks it finds, and
`frith-miner` checks the fee and the payouts in every job before working on it. A pool chooses
one of three ways to pay, fixed in its signed terms:

- **PPS+** (`Scheme::PpsPlus`): every accepted share earns its
  expected part of the block subsidy at once, found or not, less the fee; transaction fees
  are divided over the last `window` shares. The pool carries the luck. Earnings are paid
  by the pool's blocks, so between blocks the pool owes them: a worker trusts the pool for
  its unpaid balance, as with any pay-per-share pool.
- **PPLNS** (`Scheme::Pplns`): each block's whole reward is divided over the last `window`
  shares; nothing is owed between blocks.
- **Solo** (`Scheme::Solo`): each block's whole reward, less the fee, goes to the miner who
  found it; other miners get nothing from it. Shares only show that a worker is mining.
  Nothing is owed between blocks, and each job names its own miner and the operator only.

The message types and checks are in `crates/node/src/mining.rs`, the public pool list in
`crates/node/src/registry.rs`.

## Connection

1. The worker reaches the pool's onion address and port, `ID@HOST.onion:PORT`, where `ID` is
   the SHA3-384 identity of the pool's ML-DSA-87 key.
2. Both run the node's channel handshake (`channel::connect`, and `channel::open` then
   `Opened::accept` on the pool's side): the pool first sends a challenge, which a busy pool
   makes cost hash work and `channel::connect` answers by itself; then ML-KEM-1024 key exchange, the pool proves its identity with ML-DSA-87, then every message
   is sealed with AES-256-GCM. The worker does not identify itself. A pool whose key does not
   match `ID` fails here.
3. Messages are `mining::Message` values in canonical postcard encoding; anything that does
   not decode exactly is refused.

## Messages

| From | Message | Meaning |
|---|---|---|
| Worker | `Join { owner, lane, seen }` | Pay my shares to this owner key; send jobs for this lane (0 RandomX, 1 Argon2id, 2 Autolykos). `seen` is the last PPS+ payment already proved to this worker, if any; later ones are proved again after the first job |
| Pool | `Welcome { policy, prefix, servers }` | The signed fee policy, a nonce prefix (its top 24 bits start every nonce from this worker, which chooses the other 40 bits; its low 8 bits are zero), and every address that answers for this pool's identity (at most 16) |
| Pool | `Job(Job)` | A block template: header, seed, share target, payouts, the hash of each whole transaction (`Tx::content`, with proof and signature), the share weights used, and the pool's current block target in every lane |
| Worker | `Shares([(job, nonce)])` | Every two seconds, the nonces found since the last one whose hashes meet their job's share target, also for a job that has been replaced since; empty if none, at most 64. `frith-miner` drops the ones it has not sent when a job for a new block arrives |
| Pool | `Accepted([{ job, block, credited }])` | At once after every `Shares`, before checking it: the shares counted since the last answer. `block` if one was a block that joined the best chain; under PPS+, `credited` is the owner's total earnings including that share |
| Pool | `Found { job, nonce, seq }` | PPS+: the pool found a block, solved by `nonce` on `job`; `seq` numbers the payment it made |

`Shares` and `Accepted` are padded in steps of 400 bytes (`mining::beat_size`), so the
connection shows a steady beat of equal messages at any usual speed: only a worker that finds
about twenty shares in two seconds sends a longer one. A found block waits one second on
average for the next beat, about 0.2% of a seven-minute block.

## What the worker enforces

On `Welcome` (`SignedPolicy::check`, `Worker::run`):

- the policy is signed by the pool identity the worker dialed, for this network;
- the policy is well formed (valid terms, `from` before `until`) and in force now, allowing 10
  minutes of clock skew at both ends. `from` marks when this version began and may be any time
  ago; `until` is at most 14 days ahead. Pools sign for 7 days and re-sign with a later `until`
  as it nears;
- the version is not older than the highest version this worker has seen from the pool;
- the fee is at most the worker's own maximum, `--max-fee`.

The connection ends when the policy expires; the worker reconnects and receives the current
one. A fee change is a new version and applies only to new connections. The policy's `next`
field carries announced terms and when they begin; `until` is never later than that.

The worker keeps the terms its owner last accepted from each pool
(`pool-terms-ID.bin`). On a new version:

- a different payout scheme or fee recipient is refused, and mining stops until the owner
  runs `frith-miner` again with `--accept-terms`;
- any other change (fee, share window, share difficulty) within that maximum is taken, and
  `NOTICE pool terms changed: fee 3.0000% -> 3.5000%` is printed.

On every `Job` (`check_job`):

- the header is for this network and lane;
- the header commits to exactly the listed payouts and transactions;
- the share target is the block target made easier by the agreed `ease`;
- the job states a target for each of the three lanes, its own exactly as in its header;
- PPLNS: the payouts are exactly `split(terms, weights, reward)`: the fee, then the rest by
  share weight; what rounding leaves over goes to the miner with the largest payout, the last
  listed among equals. The operator is not favoured: it gets this only where it mines itself
  and is that miner. `reward` is at least the subsidy. Once the worker has had a share
  accepted, its own key is among the weights;
- solo: the payouts are exactly the worker's own key and the fee, `split(terms, [(own key, 1)],
  reward)`, and `reward` is at least the subsidy;
- PPS+: the payouts are exactly `split_pps(terms, owed, weights, subsidy, reward)`: each
  listed balance in full when the subsidy covers them all, otherwise in proportion, the rest
  carried to later blocks; leftover subsidy to the operator; fees by share weight as in
  PPLNS; one payout per owner. No balance may exceed the owner's stated earnings. While blocks
  have a subsidy, a share must be worth at least the smallest unit, so an `ease` that makes
  every share worth nothing is refused.

A job that fails any check ends the connection before any hashing.

Under PPS+ the worker also keeps its own accounts (`Earnings`):

- each `Accepted` must raise `credited` by at least `pps_credit` for that job: the subsidy
  times the chance that one share solves the block (`pow::share_part`), less the fee;
- each `Found` is checked before it counts: the job follows the rules, the nonce solves the
  header's target, and the target is no more than 64 times easier than the easiest target
  the pool's recent jobs stated for that block's lane, so an invented easy block proves
  nothing. A proof that arrives before the connection's first job waits for it. Its payment to this owner is then counted
  as proved;
- each job states, through `credited` and `owed`, what the pool counts as paid to this
  owner, including payments up to number `settled`. That may not exceed what found blocks
  proved; three jobs in a row that show more end the connection. History from before the
  worker started is taken as the pool first states it.

A worker cannot check that a pool publishes every block it finds; a pool that hides one gains
nothing, since the block pays the miners it names. Under PPS+ it also cannot check that the pool keeps paying: if the pool stops, the unpaid balance is
lost.

## What a pool must do

- Sign a `Policy { chain, pool, terms, version, from, until }` with its identity and send it
  in `Welcome`. Raise `version` whenever `terms` change.
- Give each connection a nonce prefix whose top 24 bits no other open connection has, and
  refuse nonces outside it. The 40 free bits last a miner of 50 billion hashes per second
  one 20-second job.
- Do not retire recent jobs because someone joins: anyone can join, and workers would lose
  their shares. Making new jobs for newcomers at most every 3 seconds is enough.
- PPLNS and PPS+: list the owner of every connected worker in the `weights` of every job, with
  a weight of 1 when it has no share in the window. Under PPS+ list it in `credited` too, and
  in `owed` while it has a balance. A worker ends the connection over a job that leaves its
  owner out after a share was accepted, and takes an old balance missing from its first job for
  an unproved payment.
- Build templates with the node's `ledger.template(lane, payouts)` using `split` or
  `split_pps`, and submit solved blocks with `submit_block`.
- PPS+: credit each share as it is accepted; after a block becomes the best chain, count
  its `pps_paid` part as paid, number it, and send `Found` to every worker; credit back a
  block that is later orphaned, and count it again if its branch wins after all. Balances in jobs must reflect exactly the payments numbered
  up to `settled`.
- Refuse long messages from miners. The longest `Shares` message, 64 shares, is 1,282 bytes
  and is sent as 1,600, so `Receiver::receive_up_to` with a limit of a few KB keeps strangers
  from filling the pool's memory.
- Solo: give every connection a job of its own. A block's payouts change only the body hash in
  its header, so one template per lane serves every miner.
- Count each share's weight over the last `window` shares, and refuse repeated shares. The
  weight is `mining::share_weight`: the chance that the share is a block. Hashes cannot be
  compared between lanes, since a graphics card makes far more of them than a processor for
  the same part of a block.

## One pool, many servers
A pool is its identity, not an address. Every server that holds the pool's `pool.seed` can
prove that identity, and workers refuse any server that cannot. So a pool can run several
servers under one identity, and a worker that knows the identity reaches whichever answers:

- the pool names its servers in `Welcome`; the list arrives over the channel its identity
  opened, so it needs no other signature. Public pools also sign it into their listing;
- `frith-miner` keeps each pool's list in `pool-servers.txt` and accepts the pool's ID
  alone once a list is known. It tries the servers in turn: one that does not answer
  within 90 seconds, or that fails the identity proof, is passed over, not accused;
- a front server can hold only the identity and pass each worker connection, message for
  message, to the server that keeps the books, so under PPS+ a miner's balance never splits
  between servers and that server's own address stays private.

Each onion address stays the same as long as its server keeps its `tor` directory. The
leader is still one machine: if it stops, relays keep trying the leaders in their list, and
a standby leader must start from the stopped leader's books (`pool-shares.bin`) or miners'
credit is lost and their workers stop. A pool whose books cannot be read does not start,
rather than forget what it owes. The books are not copied between leaders
automatically.

## Public listing

A pool may list itself in the peer-to-peer registry with a signed `Advert`: network, onion address, every server under its identity, name, lanes, signed fee policy, software, height,
self-reported worker count, a sequence number and a 24-hour lifetime, plus a proof-of-work
stamp with 22 leading zero bits. Nodes pass it on with `Node::advertise` and show it with
`ctl pools`. Private pools simply never advertise.
