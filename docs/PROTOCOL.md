# How Frith works, in detail

## Coins

| | |
|---|---|
| Supply | 22,000,000: 20 million mined until January 2100, 2 million allocated |
| Allocations | Founder 1,000,000, two co-founders 500,000 each, unlocked monthly over 4 years |
| Block time | 7 minutes on average |
| Block reward | About 9.4 coins, halving every 1,098,000 blocks (about 14.6 years) |
| Block limits | 60 transactions, 256 mining payouts, 30 MB |
| Smallest unit | 0.00000001 coin |
| Minimum fee | 0.001 coin per transaction |
| Mining rewards | Spendable after 100 blocks |

**After the last reward.** Block 5,490,000, about January 2100, is the last with a new reward.
From then on a block pays its miner the fees of its payments, and a block without any pays nobody.

**The founders' coins.** Each of the three gets a 48th of their share every 6,261 blocks, about
a month, for 4 years. The amounts and heights are written in the code
(`crates/core/src/params.rs`), and the three wallets in the network file, `network.txt`. Both
are part of the chain's identity, so a node with other values is on another chain. Nobody can
release a part early, and every node checks each one.

**The network file.** `network.txt` holds the name of the network, the time of its first block
and the founders' three owner codes. Every program on the network needs the same one.

## Payments

Coins are held as notes. The chain stores only a commitment to each note, in a tree of
2^32 places. A transaction spends one or two notes and creates two, or sixteen to pay up to
fifteen people at once. It carries a zero-knowledge proof (a hash-based STARK made with
Plonky3) that:

- the payer knows the key that owns the spent notes, and those notes are in the tree;
- each spent note shows its one correct nullifier, so it can be spent only once;
- every amount is in range, and what goes in equals what comes out plus the fee.

There is no trusted setup. The proof covers the network, the fee and the encrypted notes, so
nothing can be changed after signing. A one-time ML-DSA-87 key, bound by the proof, signs the
transaction. Each new note is encrypted to its owner with ML-KEM-1024 and AES-256-GCM.

Everyone can see a transaction's time, fee and number of outputs, and who receives a mining
reward until it is spent.

A transaction is about 480 KB, nearly all of it the proof. Checking it takes 10 to 40 ms.

**Many small amounts.** A transaction spends at most two notes, and both must have come to the
same address. A wallet that received many small amounts, such as mining rewards, first joins
them two at a time by paying itself, then makes the large payment. The wallet offers this when
it is needed. Each step costs the network fee.

**When a payment is final.** Undoing a payment means redoing the work of every block above it. A
wallet adds up what miners earned for those blocks and calls the payment final when that is twice
its amount, and never before 10 blocks. A payment of 5 coins needs 10 blocks, one of 94 coins
about 20. Blocks found while little is being mined count for less. After the last reward each
block counts for the usual fees of recent blocks.

If a competing branch of 3 or more blocks appears, payments above the point where it splits off
are not final until it has been gone for 6 hours. A branch counts only if it has at least half
the work of the blocks it would replace. Otherwise a few cheap blocks could hold up everyone's
payments.

## Addresses

| Kind | Starts with | Use |
|---|---|---|
| Full | `frith1` | About 2,240 characters. Works at once |
| Short | `fr1` | 53 characters. Works after the wallet has published its address, once, for 0.01 coin |
| Exchange | `frithx1`, or `frx1` when short | The payer's wallet shows itself to the owner of this address |

A wallet can make up to 256 full addresses. Nobody can tell that two of them belong to the same
wallet. An address can carry a number, so that a shop or an exchange knows which customer paid.
Every address has a checksum, and a mistyped one is refused.

## Exchange wallets

Every transaction holds a seal that names the sending wallet, locked with a random value. The
proof shows that the seal is true. An exchange wallet puts that value into the encrypted note
for the exchange, which can then open the seal and see which wallet paid. Nobody else can, and in
other payments the seal is never opened.

Only an exchange wallet can pay an exchange address. The kind is chosen when the wallet is made
and never changes. More in [EXCHANGE_INTEGRATION.md](EXCHANGE_INTEGRATION.md).

## Blocks and mining

The valid chain with the most work wins. Three kinds of mining extend the same chain:

| Lane | Algorithm | Hardware |
|---|---|---|
| 0 | RandomX | Processors |
| 1 | Argon2id, 64 MiB | Processors and memory |
| 2 | Autolykos v2, 2 GiB table | Graphics cards |

Each uses Frith's own constants, so work for another coin is not valid here.

**Difficulty.** One schedule (ASERT) keeps blocks about 7 minutes apart. For every 4 hours the
chain is behind the schedule, the next block is twice as easy to find, and for every 4 hours ahead,
twice as hard. The schedule starts at the first block, so errors never add up.

**Balance between lanes.** Each block makes its own lane 2/30 of a doubling harder and the other
two 1/30 easier. The balance of a lane stays between 3 doublings up and 3 down. If a lane loses
its miners, the others carry on. A block from a lane that has become easy counts for less work,
so an easy lane is no way to overtake the chain.

**Choosing the chain.** A node leaves its branch only for one that leads by more than a quarter of
a full block. That makes hiding blocks to cheat other miners less profitable. It checks the headers
of a long branch before it takes the blocks, and moves to it one block at a time. Payments that
were only in the old branch wait for a block again.

**Pools.** A block pays up to 256 miners directly. A miner checks these payments before it works on
a block. See [POOL_PROTOCOL.md](POOL_PROTOCOL.md).

## Network

Nodes are Tor onion services and connect only to each other's onion addresses. Both sides build a
path of relays and meet at a relay in the middle, so neither learns the other's internet address.

**Calling again.** Sometimes a node can't build its path to that relay, and it has no way to tell the
caller. So a node tries up to eight times, and a caller without an answer calls again every 15 seconds,
with at most three calls open.

**Encryption inside Tor.** Every connection is encrypted again, because Tor's own encryption is not
safe against quantum computers:

1. The caller sends a new ML-KEM-1024 public key.
2. The node returns a ciphertext, which gives both the same secret.
3. Both derive two AES-256-GCM keys from the secret and a hash of the exchange so far, one for each
   direction. The hash includes the network's identity, so programs of another network fail here.
4. The node signs that hash with ML-DSA-87. The caller hangs up if the signer is not the node it
   meant to reach. It may sign too or stay anonymous, and both look the same from outside.
5. Each message is encrypted under a counter. A changed, repeated or missing one ends the connection.

The keys serve one connection, so a node's permanent key opens no recorded traffic.

**Sizes.** A payment on its private path is filled up to 576 KiB. Every program also sends decoys of that
size, one every five minutes on average, at random times.

**Bridges.** A program tries Tor directly for a minute, then through the bridges in `bridges.txt`. If
those were needed it starts with them for a week. The file in the data folder counts before the one
beside the program. `lyrebird` provides the disguises obfs4, Snowflake, WebTunnel and meek. A
bridge takes the place of the first relay: it sees the caller's internet address, but not the
destination or the contents. `FRITH_TOR=bridges` uses bridges only, and `FRITH_TOR=direct` never does.

A node keeps 8 connections it chose itself and takes up to 64 from others. Half of its own go to
nodes it has known longest, which makes it hard to surround with false ones.

**Finding nodes.** Every day has 16 public meeting points, onion addresses worked out from the
network file alone. Nodes take turns hosting them and tell visitors which nodes they know. No
seed server is needed.

**Passing on payments.** A new payment first travels along one private path, then spreads to
everyone, so the first node seen announcing it is not the payer.

**Passing on blocks.** Peers already hold most payments, so a new block is sent as a short
list and rebuilt on arrival. The list names each payment by a hash of all of it, with its proof
and signature. A payment's own number leaves those two out, and one payment can have more than one
valid signature, so the number alone would not say which copy is in the block.

**Floods.** A busy node asks new connections for a small amount of work first. It takes a message
of more than 2 MB only from a node it asked for blocks. A peer that sends something invalid is
cut off, and one the node chose itself is left alone for a day.

**First start.** A new node asks its peers for their chains, follows the one with the most work and
checks every block of it. It fetches from several peers at once.

**Light nodes.** `frith-node --light` checks everything except the proofs inside blocks, which it
trusts to the work built on them. It keeps the last 288 blocks whole and drops the bulk of older
ones. `--client` does the same and serves no other nodes.

**Changing the rules.** There is no switch in the code and no key that can change a rule. A changed
rule means a new version of the programs. Everyone chooses whether to install it, and nodes with
different rules do not accept each other's blocks.

## Wallets

A wallet is one file, encrypted with its password (Argon2id, PBKDF2, AES-256-GCM). The 36
words restore it from the chain. They stand for 384 random bits and follow BIP-39, extended from
24 words. A passphrase can be added to them. The wallet then needs both, and nothing reminds you
of a forgotten one. Its accents may be typed as one character or two; both give the same wallet.

Signed payments do not expire. A node drops one that no block took within 72 blocks, and the
wallet can then spend those coins again.

**Busy days.** When more payments wait than a block holds, miners take the highest fees first.
A node keeps 300 waiting payments. The wallet raises its fee by itself, up to 50 times the
minimum, and the sender can choose a higher one. A payment that finds the network full waits in
the wallet and goes out when there is room. A waiting payment can be made again at twice its fee
or more. Both spend the same coins, so the chain can take only one of them.

## Protection against scams and mistakes

| | How it works |
|---|---|
| Preview | A payment is built and shown before it is sent. The tool gives each preview a code, valid for 10 minutes, and only this code sends it. The wallet has a button instead |
| Trial run | The finished payment passes every check a node makes before it is shown |
| First payment | An encrypted record of paid addresses tells a new address from a known one |
| Lookalikes | A new address whose visible start or end matches a paid one is named as a lookalike |
| Address check | Every address has a checksum |
| Exchange notice | The preview says when an exchange will learn who sent the payment |
| Sharing | The wallet shows the exchange and what it will see before it makes the file |
| Control keys | One key reads, one also pays within an optional limit of coins and hours, one does everything |
| Offline signing | The computer that holds the spend key shows the payment again before it signs |
| More addresses | Up to 256 for each ordinary wallet, which nobody can link |
| Web pages | Commands need a control key over the encrypted connection. The Mesh API refuses requests from a web page |
| Network warnings | Slow blocks, a competing chain, or a node that seems cut off |
| Fake networks | The network's identity is in every connection and payment. A newcomer follows the most work and keeps looking for nodes until its newest block is under 30 minutes old |
| Pools | A miner checks the payouts and the signed fee before it works on a block |

## Cryptography

| Use | Algorithm |
|---|---|
| Encryption keys | ML-KEM-1024 (FIPS 203) |
| Signatures | ML-DSA-87 (FIPS 204) |
| Hashes | SHA3-384 (FIPS 202); Poseidon2 inside the proofs |
| Encryption | AES-256-GCM |
| Key derivation | HKDF and PBKDF2 with SHA3-384, Argon2id |
| Payment proofs | STARK over Goldilocks with 384-bit digests, about 128-bit security against quantum computers by our estimate |

The programs are written in Rust. The libraries for ML-KEM, ML-DSA and AES come from published
projects and are listed in [CREDITS.md](../CREDITS.md). Tests compare them with the official test
vectors.

What this does not protect against is in [SECURITY.md](SECURITY.md).
