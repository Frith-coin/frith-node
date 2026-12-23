# Frith

**Private digital cash.** When you pay someone, only the two of you know about it.

![The Frith wallet, with sample figures](docs/wallet.png)

Frith means protection and sanctuary. You need no bank, no account and nobody's
permission to use it.

**[Read the white paper](docs/frith.pdf)**

The network is new, and the code has not been independently audited. Don't put in more than you
can afford to lose.

## What it gives you

- **Every payment is private.** The chain never shows who paid, who was paid or how much. There
  is no public kind of payment to choose by mistake.
- **Made to stay private.** Payments, wallets and connections use cryptography chosen to
  withstand quantum computers.
- **No one in the middle.** There is no company, no master key and no secret setup. Anyone can
  check that no coins were made out of nothing.
- **Nothing to set up.** Programs find each other inside Tor. You type no server address and open
  no port, also on shared home and mobile connections.
- **Mine with the computer you have.** Processors and graphics cards each have their own kind of
  mining, and the difficulty keeps one from crowding out the others.
- **36 words are your backup.** They bring your coins back on any computer.
- **A wallet that looks out for you.** It shows each payment before sending and warns about
  addresses made to look like one you know.
- **Works with exchanges.** A separate exchange wallet shows the sender to the exchange you pay,
  and to nobody else.

## How a payment works

![Alice sees that she pays Bob 9 coins, Bob sees that he received 9 coins, and everyone else sees scrambled values and a proof](docs/payment.svg)

1. Your balance is made of notes, like sealed envelopes with money in them. Paying uses up old
   notes and makes new ones: one for the receiver and one with your change.
2. Your wallet proves that the old notes were yours and unspent, and that the sums are right.
   The proof says nothing about the payment itself.
3. The payment travels through Tor along one path of computers before it spreads, so nobody can
   tell where it started.
4. A miner adds it to a block. The receiver's wallet finds it by trying its key on every new
   note. Each block after that makes the payment harder to undo. The wallet calls it final after
   10 blocks, or more for a large amount.

| | Who paid | Who was paid | How much |
|---|:---:|:---:|:---:|
| You | yes | yes | yes |
| The person you pay | only if you tell them | yes | yes |
| The exchange you pay | your exchange wallet | yes | yes |
| Nodes and miners | no | no | no |
| Anyone reading the chain | no | no | no |

## Programs

For Windows and Linux. Each one has its downloads on the Releases page of its own repository.

| Program | What it is for |
|---|---|
| [frith-wallet](https://github.com/Frith-coin/frith-wallet) | Hold, send and receive coins. Start here |
| [frith-miner](https://github.com/Frith-coin/frith-miner) | Earn coins with your processor and graphics card |
| [frith-node](crates/node/README.md) | Keep the full chain and help run the network |
| [frith-sdk](https://github.com/Frith-coin/frith-sdk) | Build a shop, a service or an exchange on Frith |

## The coin

| Most there will ever be | 22 million |
|---|---|
| Mined | 20 million, until January 2100 |
| Founder and two co-founders | 1 million and 500,000 each, unlocked monthly over 4 years |
| New block | Every 7 minutes, 9.4 coins at first |
| Mining | RandomX and Argon2id on processors, Autolykos v2 on graphics cards |
| Smallest fee | 0.001 coin, paid to miners |

The founders' coins are written into the rules of the chain. Every node knows when each part is
released, and nobody can release one early.

## Good to know

- The time of a payment, its fee and its number of outputs are public. So are mining rewards
  until they are spent.
- A block holds up to 60 transactions, and each can pay up to 15 people.
- While few people mine, someone with more computing power than all of them could rewrite recent
  blocks. Wait longer before trusting a large payment.
- Tor makes tracing hard, not impossible, for someone who can watch both ends of a connection.
- One payment can spend two received amounts. A wallet with many small ones joins them first.
- Payments can't be undone, and lost words can't be replaced.
- Nobody can change the rules for you. New rules need a new version, and you decide whether to
  install it.

More in [Security and known limits](docs/SECURITY.md).

## Documents

- [White paper](docs/frith.pdf)
- [How Frith works, in detail](docs/PROTOCOL.md)
- [For developers](docs/SDK.md)
- [For pools](docs/POOL_PROTOCOL.md)
- [For exchanges](docs/EXCHANGE_INTEGRATION.md)

## Report a problem

Open an issue in the repository of the program: [wallet](https://github.com/Frith-coin/frith-wallet/issues),
[miner](https://github.com/Frith-coin/frith-miner/issues), [node](https://github.com/Frith-coin/frith-node/issues)
or [developer toolkit](https://github.com/Frith-coin/frith-sdk/issues). Never post your secret words, your
password, `wallet.key` or a `.seed` file. Report security problems privately, on the Security tab.

## Build

```sh
cargo build --release --locked -p frith-node
```

The other programs build the same way in their own repositories.

Windows needs GCC on `PATH`. Linux needs a C compiler, pkg-config and `libssl-dev`.
`scripts/reproducible_build.sh` builds twice and prints checksums to compare with a release.

Run the tests with `cargo test --workspace --release --locked`.

## License

MIT. [Credits](CREDITS.md), [third-party licenses](THIRD_PARTY_LICENSES.txt).
