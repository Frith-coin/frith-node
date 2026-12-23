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
reward until it is spent. A payment to an exchange address also lets that exchange, and nobody
else, see which wallet paid it.

A transaction is about 480 KB, nearly all of it the proof. Checking it takes 10 to 40 ms.

## Blocks and mining

The valid chain with the most work wins. Three kinds of mining extend the same chain:

| Lane | Algorithm | Hardware |
|---|---|---|
| 0 | RandomX | Processors |
| 1 | Argon2id, 64 MiB | Processors and memory |
| 2 | Autolykos v2, 2 GiB table | Graphics cards |

Each uses Frith's own constants, so work for another coin is not valid here. One schedule
(ASERT) keeps blocks about 7 minutes apart. A block from one lane makes that lane harder and
the other two easier, within limits. If a lane loses its miners, the others carry on.

A node leaves its branch only for one that leads by more than a quarter of a full block. That
makes hiding blocks to cheat other miners less profitable.

## Network

Nodes are Tor onion services and connect only to each other's onion addresses. Inside Tor,
every connection is encrypted again: ML-KEM-1024 for the key, ML-DSA-87 to prove identity and
AES-256-GCM for the messages. Where Tor is blocked, programs use Tor bridges.

**Finding nodes.** Every day has 16 public meeting points, onion addresses worked out from the
network file alone. Nodes take turns hosting them and tell visitors which nodes they know. No
seed server is needed.

**Passing on payments.** A new payment first travels along one private path, then spreads to
everyone, so the first node seen announcing it is not the payer. Nodes also send decoys of the
same size.

**Passing on blocks.** Peers already hold most payments, so a new block is sent as a short
list and rebuilt on arrival.

**Floods.** A busy node asks new connections for a small amount of work first.

**Light nodes.** `frith-node --light` checks everything except the proofs inside blocks, and
drops old block contents.

## Wallets

A wallet is one file, encrypted with its password (Argon2id, PBKDF2, AES-256-GCM). The 36
words restore it from the chain. Signed payments do not expire. A node drops one that no
block took within 72 blocks, and the wallet can then spend those coins again.

**Busy days.** When more payments wait than a block holds, miners take the highest fees first.
A node keeps 300 waiting payments. The wallet raises its fee by itself, up to 50 times the
minimum, and the sender can choose a higher one. A payment that finds the network full waits in
the wallet and goes out when there is room. A waiting payment can be made again at twice its fee
or more. Both spend the same coins, so the chain can take only one of them.

## Cryptography

| Use | Algorithm |
|---|---|
| Encryption keys | ML-KEM-1024 (FIPS 203) |
| Signatures | ML-DSA-87 (FIPS 204) |
| Hashes | SHA3-384 (FIPS 202); Poseidon2 inside the proofs |
| Encryption | AES-256-GCM |
| Key derivation | HKDF and PBKDF2 with SHA3-384, Argon2id |
| Payment proofs | STARK over Goldilocks with 384-bit digests, about 128-bit security against quantum computers by our estimate |

What this does not protect against is in [SECURITY.md](SECURITY.md).
