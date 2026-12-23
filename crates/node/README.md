# frith-node

Runs a full Frith node. It keeps the whole chain, checks every block and payment itself, and
helps others connect. Not independently audited.

## Start

Download it from [Releases](https://github.com/Frith-coin/frith-node/releases), unpack it and keep the
files together.

Open `frith-node.exe` on Windows, or run `./frith-node` on Linux. That's all. It finds the network
through Tor, without a server address or an open port.

```
Connecting to Tor...
Tor      connected; publishing this node's addresses
Ready  frith-sdk and frith-miner --node can reach this node now
block 46  Argon2id   8s after 45
block 47  RandomX    1m 05s after 46
block 48  Argon2id   28s after 47
```

Stop it with Ctrl+C. It continues where it left off.

The first start takes longest, because the node checks every block since the first one. It
continues from there the next time.

## What it needs

- 64-bit Windows 10 or 11, or Linux with glibc 2.39 or newer, such as Ubuntu 24.04.
- 1 GB of free memory.
- Disk space for the chain, see below.
- An internet connection. No open port, no fixed address, and a mobile or shared one will do.

## Why run one

- You trust nobody else's copy of the chain.
- You can mine without a pool, with `frith-miner --node`.
- Every node makes the network harder to block and payments harder to trace.

A node holds no coins and earns none.

## Options

    --datadir DIR          keep the chain in DIR
    --peer ID@HOST:PORT    connect to this node first
    --light                don't check the proofs in blocks; catches up faster
    --client               like --light, and serve no other nodes
    --verbose              print a status line every minute

A full node checks every proof itself. A light one trusts the proofs in blocks to the work built
on them, and still checks the work, the rewards and that no coin is spent twice. It keeps the last
288 blocks whole and only the essential parts of older ones.

## Where Tor is blocked

If Tor can't be reached directly, the node tries the bridges in `bridges.txt` by itself. To use
bridges of your own, add them to that file, one per line. Keep `lyrebird` beside the program,
since it makes the connection look like something else.

## Space

The chain grows by up to 6.2 GB a day if every block is full. It is stored in
`%APPDATA%\Frith\node` or `~/.frith/node`. On the test network it is `Frith-test\node` or
`.frith-test/node`.

## Warnings

The node says when blocks come slowly, when a competing chain appears, and when it seems cut off
from the network. Wait with large payments until the warning is gone.

## Report a problem

Open an [issue](https://github.com/Frith-coin/frith-node/issues). Say what you did, what happened and
which system you use. Never post your secret words, your password, `wallet.key` or a `.seed`
file. Report security problems privately, on the
[Security](https://github.com/Frith-coin/frith-node/security) tab.
