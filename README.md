# Frith

Private digital cash. Payments hide who paid, who was paid and how much. All traffic goes
through Tor, and the cryptography is post-quantum.

Frith is in testing. Test coins have no value, and the code has not been independently
audited. Known risks are in [SECURITY.md](docs/SECURITY.md).

## Features

- **Private payments.** The chain doesn't show the sender, the receiver or the amount.
- **Post-quantum.** Payments, wallets and connections use cryptography chosen to hold up against
  quantum computers.
- **Tor only.** Every program connects through Tor, so others don't see your internet address.
- **Nothing to set up.** Programs find each other without a central server, open ports or
  addresses to type, also behind shared home and mobile connections.
- **Mine with what you have.** Processors and graphics cards each have their own kind of mining.
- **36 words are your backup.** They restore the wallet on any computer.
- **Checks before you pay.** The wallet shows the payment first, and warns about new addresses
  and ones that look like an address you paid before.
- **Works with exchanges.** A separate exchange wallet shows the sender to the exchange being
  paid, and to nobody else.

## How it works

**Coins.** Your balance is made of notes, like sealed envelopes with money in them. The chain
stores each note as a scrambled value that only its owner can open.

**Payments.** Paying uses up old notes and makes new ones: one for the receiver and one with
your change. Your wallet adds a proof that you own the old notes, that they weren't spent
before, and that no coins were created. Nodes check the proof without learning who paid whom or
how much. The receiver's wallet finds the payment by trying its key on new notes.

**Blocks.** Miners collect payments into blocks and compete to add the next one, as in Bitcoin.
Rewriting old blocks means redoing their work, so a payment gets safer with every block after
it. The chain with the most work wins.

**Three kinds of mining.** RandomX and Argon2id run on processors, Autolykos v2 on graphics
cards. Any of them can find the next block. Difficulty adjusts so blocks stay about 7 minutes
apart, and it shifts between the three so one doesn't crowd out the others for long.

**Network.** Nodes meet at places inside Tor that change every day and that anyone can work out
from the network file. Each connection is encrypted again inside Tor with post-quantum keys.

**Pools.** A pool pays its miners directly in the blocks it finds. The miner checks the fee and
the payouts before working on a block.

## Limits

- Fees, the time of a payment and its number of outputs are public. So are mining rewards until
  they are spent.
- A block holds up to 60 transactions, each paying up to 15 people.
- While few people mine, someone with more computing power than all of them could rewrite recent
  blocks.
- Tor makes tracing hard, not impossible, for someone who can watch both ends of a connection.

## Programs

- [frith-wallet](https://github.com/Frith-coin/frith-wallet): the wallet
- [frith-node](crates/node/README.md): runs a full node
- [frith-miner](https://github.com/Frith-coin/frith-miner): mines, for a pool or with your own node
- [frith-sdk](https://github.com/Frith-coin/frith-sdk): tools for developers

## The coin

- 22 million at most. 20 million are mined until January 2100. The founder gets 1 million and
  two co-founders 500,000 each, unlocked monthly over 4 years.
- One block every 7 minutes, 9.4 coins each at first.
- Mined with processors (RandomX, Argon2id) and graphics cards (Autolykos v2).
- Fees start at 0.001 coin and go to miners.

## Build

```sh
cargo build --release --locked -p frith-node
```

The other programs build the same way in their own repositories.

Windows needs GCC on `PATH`. Linux needs a C compiler, pkg-config and `libssl-dev`.
`scripts/reproducible_build.sh` builds twice and prints checksums to compare with a release.

Run the tests with `cargo test --workspace --release --locked`.

## Documents

- [White paper](docs/frith.pdf)
- [How Frith works, in detail](docs/PROTOCOL.md)
- [Security and known limits](docs/SECURITY.md)
- [For developers](docs/SDK.md)
- [For pools](docs/POOL_PROTOCOL.md)
- [For exchanges](docs/EXCHANGE_INTEGRATION.md)

## License

MIT. [Credits](CREDITS.md), [third-party licenses](THIRD_PARTY_LICENSES.txt).
