# Exchange integration

For exchanges, custodians and payment processors integrating Frith. The
network is new, and the software is not independently audited. `DIR` below is a node's data
folder.

## What is different about Frith

- **Everything is private by default.** Ordinary transactions show no sender, recipient
  or amount. Only the wallet that received a payment can see it.
- **Exchange addresses** (`frithx1…`) tell the exchange who paid. A wallet paying one
  seals the sending wallet into the exchange's own encrypted note, with the key that opens
  the transaction's sender seal. Every transaction carries a seal, and its proof ties the
  seal to the wallet that spent the coins, so the exchange learns the sender with proof.
  Nobody else learns anything, not even that the payment went to an exchange: an
  ordinary payment's seal looks the same and is never opened. Ordinary addresses
  (`frith1…`) reveal nothing to anyone.
- **Payment references.** One wallet can hand out a different deposit address to each
  customer: the address carries a number that every payment to it carries back, sealed
  so only the exchange reads it.
- **Tor and post-quantum encryption only.** Nodes, pools and the Mesh API reach each
  other only through Tor onion services, inside Frith's ML-KEM-1024 channel.
- **Post-quantum keys.** Addresses hold a 1,568-byte ML-KEM-1024 key, so they are long
  (about 2,240 characters).

## Units and fees

- 1 FRI = 100,000,000 base units. JSON answers give amounts in base units, as integers.
- Text commands take amounts in FRI with up to 8 decimals.
- Minimum fee: 0.001 FRI per transaction (100,000 base units). The
  fee is per transaction, not per byte, so a batch payment costs one fee. While a full
  block of payments is waiting the wallet offers more, at most 50 minimum fees; `status`
  and the Mesh metadata give it as `suggested_fee`, and every preview shows the fee used.
  `next_fee` in `status` has no such limit: it goes ahead of everything waiting now. See
  [A busy network](#a-busy-network).
- A signed transaction has no expiry. Nodes drop one that no block took within 72 blocks
  (about 8 hours), and its notes can be spent again, but a kept copy stays valid until they
  are. To pay a customer again, use `faster TXID`, which spends the same notes. A new `pay`
  could reach them twice.
- Blocks come every 7 minutes on average, across three proof-of-work lanes.

## Running a node

```
frith-sdk init DIR
frith-node --datadir DIR
```

`init` creates the wallet (`wallet.key`, encrypted with `FRITH_PASSWORD`) and shows its 36
secret words. Keep the words, or a copy of that file and the password, offline: nothing
else brings the coins back. `frith-node` joins the network over Tor, creates the three control keys on
first start and serves the local control channel. Nothing listens on a public interface.

The wallet can always be rebuilt from its secrets and the chain, so a lost database costs
only a rescan.

## Talking to the node

`frith-sdk ctl DIR COMMAND` runs one command over an encrypted loopback channel. The node
serves up to 32 commands side by side, each for at most 60 seconds.
Prefix `json` for a JSON answer:

```
frith-sdk ctl DIR json status
```

Each control key allows a different level, and `ctl` uses the strongest key in `DIR`:

| Key file | Allows |
|---|---|
| `control-read.seed` | status, received, validate, block, pools |
| `control-wallet.seed` | the above, plus pay, pay-many, faster, join, confirm, signed |
| `control.seed` | everything, including block import and export |

A deposit monitor needs only `control-read.seed`, `control.txt` and `network.txt` in its
own folder. It cannot spend.

A file `control-wallet.limit` beside the node's keys, holding `COINS HOURS` (for example
`50 24`), caps what `control-wallet.seed` may pay out in any such span, fees included; payments count when
they are prepared. The admin key is never limited. The node keeps the running total in
`control-wallet.spent`, so a restart does not clear it. A node that cannot read either file stops
and says so, rather than run without the limit.

JSON errors come back as `{"error": "..."}`, and `ctl` exits with a non-zero status.

## Mesh (Rosetta) API

Frith serves Coinbase's Mesh API, formerly called Rosetta (version 1.4.13). As with
everything else in the network, it travels only over Tor and post-quantum encryption.
There is no plain HTTP mode.

```
frith-sdk mesh DIR                                          beside the node
frith-sdk mesh-client CLIENTDIR ID@ONION:PORT --port 8080   on the exchange's machine
```

- `mesh` publishes the API as a Tor onion service, with its own Tor state in
  `DIR/mesh-tor`, and writes its address to `DIR/mesh.txt`. It acts through the control
  key in `DIR`, which sets what it can do: `control-read.seed` serves the Data API, and
  `control-wallet.seed` also sends payments.
- Every connection runs inside Frith's post-quantum channel. ML-KEM-1024 agrees the keys,
  AES-256-GCM encrypts, and both sides prove an ML-DSA-87 identity. The client checks the
  server's identity against the address, and the server answers only clients listed in
  `DIR/mesh-clients.txt`. That file holds one identity per line and is read for every
  connection, so access is granted or withdrawn without a restart. Up to 16 listed clients
  are served at once; callers not on the list wait apart and cannot take those places.
- `mesh-client` needs `network.txt` in `CLIENTDIR`. It prints its identity when it starts
  (add that line to the server's `mesh-clients.txt`). It then serves the API to standard
  Mesh tools as HTTP on its own machine's 127.0.0.1, because those tools speak nothing
  else, and it refuses any other address. That last step never reaches a network. Requests
  sent by a web page (those with an `Origin` header) are refused.
- Tor's own encryption is not post-quantum; the channel inside it is. Traffic recorded
  today and decrypted at the Tor layer later is still sealed by ML-KEM-1024.
- A request is resent only if sending it failed, so a dropped connection never confirms a
  payment twice. If the connection drops after a submit, check `/mempool` or `received`
  before trying again.

| Endpoint | What it returns |
|---|---|
| `/network/list`, `/network/status`, `/network/options` | Network `frith` / `frith-main`, tip, genesis, sync state. Peers are an empty list: they are onion services whose addresses stay private |
| `/block`, `/block/transaction` | Every transaction with its public fee and output count, and operations for this node's own wallet only. Notes that settle without a transaction in the block (mining rewards and allocations) appear under `settled-HEIGHT` |
| `/account/balance`, `/account/coins` | This wallet only, at the tip. Any form of its address is accepted; any other wallet gets error 6 |
| `/mempool`, `/mempool/transaction` | Transactions that may be shown to anyone; no operations, since contents are private |
| `/construction/*` | Payments to up to 15 recipients; see below |

Operations use the UTXO model: each note is a coin named `TXID:INDEX`, or `note-POSITION`
for rewards and allocations. `OUTPUT` creates a coin, `INPUT` spends one, `REWARD` is
mining income. Each operation's metadata carries the payment `reference`, the proven
`sender` (or `null`) and the `kind` (`deposit`, `change` or `reward`).

**Differences from the Mesh specification**, because Frith keys are not on a standard
curve:

- A payment is a proof made with the wallet's spend key, not a curve signature.
  - **Hot wallet** (the node holds the spend key): `/construction/payloads` builds and
    checks the transaction and returns no signing payloads, `/construction/combine`
    passes it through, and `/construction/submit` sends it. It must be submitted within
    10 minutes of `payloads`.
  - **Watch-only wallet** (see Cold storage): `/construction/payloads` returns one
    payload whose `hex_bytes` are the planned payment. Write those bytes to a file, sign
    it on the offline machine with `frith-sdk sign`, and pass the signed file's bytes,
    hex-encoded, as `hex_bytes` of the one signature to `/construction/combine`. The
    combine step has the node check the signed file against the plan: the same notes, fee and
    change. The file of another payment is refused. A signed payment hides whom it pays, so
    when another of the node's plans fits it too, it is refused as well: plan and sign again.
- `/construction/derive` is not supported: an address holds an ML-KEM key and an owner
  code, not one public key. Read addresses from `ctl DIR address`.
- `historical_balance_lookup` is false.

## Addresses

```
frith-sdk ctl DIR address                         ordinary address
frith-sdk ctl DIR address exchange                exchange address
frith-sdk ctl DIR address exchange reference 42   exchange address for customer 42
frith-sdk ctl DIR address short exchange reference 42   the same, short form
frith-sdk ctl DIR publish                         once: lets payers use short forms
frith-sdk ctl DIR json validate ADDRESS
```

- An address is `frith1` or `frithx1`, then base58 (Bitcoin's alphabet) in 8-byte
  blocks, as Monero encodes. It is 2,239 characters, or 2,250 with a reference (one more
  for `frithx1`). It contains no `0`, `O`, `I`, `l`, `+`, `/`, `-` or `_`.
- It ends with an 8-byte SHA3-384 checksum over the prefix and contents, and the ML-KEM
  key inside must be valid. `validate` checks all of this and reports
  `{"valid": true, "exchange": true, "reference": 42}`.
- A reference is a number from 0 to 18,446,744,073,709,551,615. All of a wallet's
  addresses share one key, so scanning costs the same however many customers there are.
- Every form of one wallet's address pays the same wallet. Only the reference, and
  whether the payer tells this wallet who it is, differ.

**Short addresses.** A wallet that has published its address once (`ctl DIR publish`,
ten minimum fees, or `ctl WATCH request FILE publish` for an offline signer) can give out
a short form instead:

- `fr1` or `frx1`, then base58: 53 characters, or 64 with a reference (one more
  for `frx1`). It holds a 32-byte key into the chain's directory of published addresses, the
  same flags and reference as the long form, and a 4-byte checksum.
- A payer's node looks the full address up in the directory, so payments are exactly as
  private and post-quantum as to the long form. The directory key is a SHA3-384 hash of
  the owner code and ML-KEM key together, so nobody can publish a different key under
  someone else's short address.
- Every command and Mesh endpoint that takes an address takes a short one. `validate`
  reports `"short": true` and whether it is published; paying an unpublished one fails
  before anything is built.
- Publishing shows on chain that an address exists, not who pays it. Publish from a small
  note if the notes a transaction spends should not be tied to this address.

**Addresses nobody can link.** Every form above shows the same owner code and key, so two
people holding them can tell they reach one wallet. `ctl DIR address new` issues another
receiving address, up to 256, sharing no visible part with the others: its owner code
comes from its own nullifier key and its ML-KEM key from its own seed, both derived from
the wallet's view secret, while the spend key stays the same. Give a
new one to each payer who should not be linked to the others.

- `ctl DIR address N` shows address N again; `json received` reports `address_index`.
- The count is kept in `addresses.txt`. A wallet restored elsewhere finds payments to
  addresses up to the count it is given there, so copy that file with the wallet.
  `frith-sdk watch` copies it; copy it again when the wallet makes more addresses.
- Each address in use adds one ML-KEM decapsulation per output scanned.
- One transaction spends notes of one address, so a payment larger than any address
  holds fails with `Funds`. Gather them first by paying the main address from each.
- Watch-only copies and offline signers derive every address from the same secrets.

Give each customer their own exchange address with a reference, and credit deposits by
reference. Only exchange wallets (below) pay it. An exchange's own wallet that sends
withdrawals to other exchanges must be one too: `frith-sdk init DIR --exchange`.

## Detecting deposits

```
frith-sdk ctl DIR json received FROM_HEIGHT
```

This lists every note the wallet received at or above `FROM_HEIGHT`, spent or not, oldest
first:

```json
{"tx": "3f…", "index": 0, "reference": 42, "sender": "9a…",
 "from_exchange_wallet": true, "kind": "deposit",
 "amount": 150000000, "height": 1834, "depth": 12, "advised_depth": 10,
 "final": true, "held_by_competing_branch": false, "spent": false}
```

| Field | Meaning |
|---|---|
| `tx`, `index` | The paying transaction and output; with the chain, this identifies the deposit. `null` for mining rewards |
| `reference` | The number in the address the payer used; 0 if it had none |
| `sender` | The sending wallet (its owner code), proven by the transaction's sender seal, or `null` if the payer did not reveal it |
| `from_exchange_wallet` | The payment came from an exchange wallet. Credit only deposits where this is true |
| `kind` | `deposit`, `change` (the wallet's own transaction) or `reward` |
| `depth` | Blocks from the deposit's block to the tip, both counted |
| `advised_depth`, `final` | See confirmations, below |

Credit a deposit once, keyed by `tx` and `index`, when `final` is true. Poll `received`
from a height a little below the last one processed: after a reorganization the list is
rebuilt from the new chain, and a deposit can move to another height or disappear.

**Deposits to refuse.** The standard programs pay an exchange address only from an exchange
wallet. The network cannot tell which address form a payer used, so a changed program can
still pay one from an ordinary wallet, or hide itself. Such a deposit shows
`"from_exchange_wallet": false`, and `"sender": null` when the payer is hidden or the sealed
sender is false. Decide a policy for it, for example holding it until the customer explains
it.

## Exchange wallets

A customer keeps a separate **exchange wallet** and deposits from it. It is made with
"Exchange wallet" ticked in the wallet app, or `frith-sdk init DIR --exchange`; no exchange
is named.

- It is the only kind that pays exchange addresses. An ordinary wallet refuses, so nobody
  names an ordinary wallet to an exchange by mistake. It can pay its owner's exchange wallet
  like any other wallet, and the exchange does not see that wallet.
- Each deposit tells the paid exchange which wallet sent it, proven by the sender seal, and
  that it is an exchange wallet. Both travel inside the note sealed to the exchange's
  ML-KEM-1024 key. Other exchanges, nodes and people see a payment like every other: the
  consensus rules and the shape of transactions are the same.
- The mark is part of the salt that opens the sender seal: 256 random bits, then 128 bits of
  a hash of them and the sender. It is the paying program's word, not proven like the sender,
  so a changed program could set it on an ordinary wallet.
- It stays an exchange wallet for good. The wallet file says so under the password, and so
  do the secret words: their check bits are flipped, which also gives other keys, so the
  words never open an ordinary wallet, and an ordinary wallet's words never open one of
  these.
- It keeps one address (`address new` is refused). Two exchanges paid from one exchange
  wallet could compare notes and see the same sender; use one wallet for each to avoid it.

### Linking

An exchange may want to see more of a customer than deposits. A customer who agrees can open
the exchange wallet to it. The wallet app writes the file on its Exchange page, for the
exchange paid last.

```
frith-sdk link DIR ADDRESS OUT            # shows what would be shared, shares nothing
frith-sdk link DIR ADDRESS OUT CODE       # writes the link file
```

- `ADDRESS` is the numbered deposit address the exchange gave the customer. Only an exchange
  wallet can be linked, so an ordinary wallet cannot be opened by mistake.
- The link file is sealed to the ML-KEM-1024 key in the exchange's deposit address
  (AES-256-GCM, key from HKDF-SHA3-384). The customer uploads it where they are logged in
  to the exchange; whoever else gets it cannot read it.
- It lets the exchange read every payment the wallet received or sent, before and after
  linking: amounts, fees, times, transaction ids and the balance. It holds no key that
  moves coins. It does not show the addresses the wallet pays.
- It holds no name or document. Identity checks stay between customer and exchange.
- It cannot be taken back. To be private again the customer moves the coins to another
  wallet, whose payments the exchange cannot follow.
- Coins that its owner hides by changing the software look like coins from a stranger once they arrive.
- Whoever holds the link file's contents can read the wallet, so an exchange must guard
  its own view secret: it opens every link sent to it.

A deposit from the linked wallet names that wallet as its sender, with proof. That shows
the customer holds its spend key, not just a copy of its view secret.

## Origin reports

A linked wallet shows coins arriving, not where they were before. The owner of the wallet
that sent them can prove that, for one payment and one exchange:

```
frith-sdk ctl DIR origin PLAN TXID                # follows the payment back; shares nothing
frith-sdk origin DIR PLAN ADDRESS OUT             # shows what the exchange would learn
frith-sdk origin DIR PLAN ADDRESS OUT CODE        # proves it and seals it to the exchange
```

- The report follows the payment back through the wallet's own transactions to mining
  rewards, founder allocations and payments from others, up to 32 inputs.
- Each step opens one spent note (amount, block, the wallet's owner code) and proves with a
  transfer proof that the named transaction spent it. The exchange checks that against its
  own chain. See `crates/core/src/origin.rs`.
- A transaction has two inputs. One that held nothing is proven empty, and any input neither
  shown nor proven empty is counted, so a second source cannot be left out unnoticed.
- The wallet's nullifier key is not revealed, so other spending stays hidden. The owner
  code does show which mining rewards were paid to that wallet.
- Amounts are shown whole, change included. A payment from someone else ends the trail: its
  payer is not named, though an exchange that made that payment would recognize it. The
  reader cannot tell this from a customer who stops at an earlier payment of their own,
  only that the trail stops there, and at which transaction.
- A report is bound to one exchange, payment and network, and convinces no other.
- Making one needs the spend key. The plan can be made by a watch-only node and proven
  offline.

`crates/core/src/share.rs` and `origin.rs` hold both formats, with `Link::open`,
`origin::open` and `origin::verify` for an exchange's own systems.

## Confirmations

A deposit is `final` once the blocks above it carry work that cost miners about twice
its value, it is at least 10 blocks deep, and no competing branch threatens it.

- **Work, not block count.** Reversing a payment means redoing the work of every block
  above it. Each block counts its reward scaled by its work against the usual level (the
  higher median of the last two two-week windows). When mining slows, new blocks carry
  less work and count for less, so deposits automatically wait for more of them.
  `advised_depth` is the depth at which a deposit became final, or the estimate at
  today's mining rate.
- **Slow mining.** `status` warns when recent blocks carry under half the usual work.
- **Competing branches.** A branch of 3 or more blocks that forks off the best chain, with at
  least half the work of the blocks it would replace, is what a rewrite attempt looks like. The node reports it in `status`, and deposits above
  its fork show `"held_by_competing_branch": true` and are not final until it has been
  gone for 6 hours.

This assumes nobody can turn on cheap borrowed hash power. Hardware built for other coins'
algorithms can be pointed at this chain, so on a young network wait longer than advised,
especially for large deposits. `status` also warns when the node may be cut off
from most of the network, and deposits received since then must not be treated as final.

## Withdrawals

Every payment is previewed first and sent only after it is confirmed:

```
frith-sdk ctl DIR json pay ADDRESS AMOUNT
frith-sdk ctl DIR json pay-many FILE
frith-sdk ctl DIR json confirm CODE
```

- `pay-many FILE` pays up to 15 recipients in one transaction. `FILE` holds one
  `ADDRESS AMOUNT` line per recipient; blank lines and `#` comments are skipped. It reads
  a file because Windows limits a command line to about 32,000 characters, less than 15
  addresses.
- The preview builds the transaction, runs every rule a node would apply, and returns a
  `code`, the fee, the total and `tells_exchange_sender`. Nothing has been sent at this
  point.
- `confirm CODE` within 10 minutes sends it and returns
  `{"sent": ["TXID"], "waits_for_room": false, "warning": null}`. `warning` is a text when the
  payment went out but the node could not save its record of it, for example on a full disk.
  Do not pay again: note the id, free the disk and watch for the payment in a block. `join` and
  `submit` answer with the same field.
- A transaction spends at most two notes from one receiving address. If a payout needs more, it
  is refused with "join them first". `join AMOUNT` then pays the wallet's own notes together, up
  to 20 payments at a time, and answers `{"sent": ["TXID"], "fee": FEE, "left": N, "height":
  HEIGHT}`, with the chain's height at that moment. Run it again after the next block until
  `sent` is empty, then make the payout.
- Paying another exchange's `frithx1` address tells that exchange this wallet is the
  sender, and the preview says so.

A batch is about 526 KB in all, against about 482 KB for a single payment, so batching
saves both fees and block space.

### A busy network

A block holds 60 transactions, and a node keeps 300 waiting ones, the highest fees first.

```
frith-sdk ctl DIR json sending                       # withdrawals no block has yet
frith-sdk ctl DIR json pay-many FILE fee 0.08        # choose the fee
frith-sdk ctl DIR json faster TXID                   # preview it again at a higher fee
```

- A preview gives `blocks_before`, the full blocks of others that offer as much or more, and
  `next_fee`, which goes before them. `fee COINS` after `pay` or `pay-many` sets the fee. One
  below the minimum, or over ten times `next_fee`, is refused.
- When every place is taken by higher fees, the preview and `confirm` say `"waits_for_room":
  true`. The node keeps the payment, also over a restart, and sends it when there is room. It
  keeps up to 60 such payments.
- `sending` gives each payment's `state`: `waiting` for a block, `held` until there is room, or
  `dropped` when no block took it in time. The coins of a dropped payment can be spent again.
- `faster TXID` previews the same payment at the higher of `next_fee` and twice its fee;
  `confirm` sends it. It spends the same notes, so only one of the two can ever count, and it
  has a new transaction id. It works for `dropped` payments too.
- With offline signing, `request plan.frq faster TXID` plans it for the signer. The node must
  have made the first plan since it started, or have sent the payment before. A signed payment
  hides whom it pays, so when two of the node's plans fit it, the node does not guess: `faster`
  is refused, and the payment is planned again by hand.
- `sending` needs only `control-read.seed`; `faster` needs `control-wallet.seed`, and its whole
  fee counts toward `control-wallet.limit`.

## Cold storage

**Offline signing.** The spend key can stay on a machine that never touches a network:

```
frith-sdk watch DIR WATCH               # once: a watch-only copy of DIR's wallet
frith-node --datadir WATCH                # the online node, with no key that moves coins
frith-sdk ctl WATCH request plan.frq pay ADDRESS AMOUNT    # or pay-many FILE
frith-sdk sign DIR plan.frq signed.frt          # offline: shows the payment and a code
frith-sdk sign DIR plan.frq signed.frt CODE     # offline: proves and signs
frith-sdk ctl WATCH submit signed.frt           # online: sends it
```

- The watch-only node sees every deposit and balance, plans payments and sends signed
  ones, but `pay` and `pay-many` fail on it.
- `request` writes a file holding the notes to spend, their tree paths, the recipients and
  the fee: everything the proof needs, so the signer needs no chain. The notes it plans
  stay out of other plans for 72 blocks (about 8 hours); `ctl WATCH release` frees them
  sooner. A signed file you decide not to send stays valid: destroy it, and spend one of its
  notes another way.
- `sign` without a code shows every recipient in full, the amounts, the fee and the
  network, and refuses a plan that does not return its change to this wallet, that is for
  another network, or that pays an exchange address from an ordinary wallet. Run it again with
  the code it showed to sign; the code
  is tied to that exact file. Proving takes a few seconds.
- Carry files between the machines by removable media. The plan holds no key; the signed
  file holds a finished transaction, nothing more.
- `ctl WATCH json status` reports `"can_sign": false` for a watch-only node.

**Reserves.**

- Keep most funds in a separate wallet whose spend key never touches an online machine (see
  the offline signing above). A payment made with a stolen spend key is final.
- Move deposits from the hot wallet to that wallet's address with ordinary payments. For a large
  sum made of many deposits, use `join AMOUNT` first.
- Keep copies of each wallet file and its password offline, in separate places.

## Things to show customers

- Display the whole address or a QR code (byte mode). Do not truncate it in a way a
  customer could mistake for a complete address.
- Explain that a deposit to an exchange address tells the exchange, and nobody else,
  which wallet sent it, and that ordinary Frith payments tell nobody anything.

## Limits

- Nodes cannot tell which payments go to exchanges. The wallet applies the exchange-wallet
  rule, and `received` shows whether each deposit named its sender.
