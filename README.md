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
  no port, also on shared home and mobile connections. [More](#how-your-connection-is-hidden)
- **Mine with the computer you have.** Processors and graphics cards each have their own kind of
  mining, and the difficulty keeps one from crowding out the others.
- **36 words are your backup.** They bring your coins back on any computer.
- **A wallet that looks out for you.** It shows each payment before sending and warns about
  addresses made to look like one you know. [More](#protection-against-scams-and-mistakes)
- **Works with exchanges.** A separate exchange wallet shows the sender to the exchange you pay,
  and to nobody else. [More](#how-exchanges-work-with-frith)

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

## How your connection is hidden

A payment is protected three times on its way.

1. **Tor hides where it comes from.** Everything goes through several relays run by volunteers. Each
   one knows only the relay before it and the one after it. Nodes live inside Tor too, so nobody
   learns your internet address, and you don't learn theirs.
2. **A second encryption inside Tor hides what is said.** Tor's own encryption is not safe against
   quantum computers. So each connection makes a new secret key with ML-KEM-1024, encrypts every
   message with AES-256-GCM, and checks the node's ML-DSA-87 signature to be sure it is the right one.
   The key is used once. Stealing a node's permanent key later doesn't open old connections.
3. **The payment itself is locked for the receiver.** Your wallet encrypts it before sending. The
   nodes that pass it on can check it, but can't read it.

Payments on their first path are all filled up to the same size. Your programs also send dummies of
that size at random times, so your traffic doesn't easily show when you pay.

**Where Tor is blocked,** the programs use bridges. A bridge is a Tor relay that is not on the public
list, and the connection to it is disguised: as random data, a video call or a visit to a website.
The programs try Tor directly first, because bridges can be slower, and switch by themselves after a
minute. A bridge learns no more than any first relay, and everything inside stays encrypted. You can
add bridges of your own, or use bridges only; the README of each program says how.

| | What they can see |
|---|---|
| Your internet provider | that you use Tor, or a disguised connection if you use a bridge |
| The first relay, or the bridge | your internet address, but not where your messages go |
| The node you talk to | a sealed payment, but not your internet address |
| The person you pay | the amount |

## Protection against scams and mistakes

A payment can't be undone, so the programs help before it is sent.

| | What it does |
|---|---|
| Preview | Shows the address, amount and fee. Only the payment you saw can be sent |
| Trial run | Checks the payment against every rule of the network before you confirm it |
| First payment | Says when you have never paid an address, and how often you paid a known one |
| Lookalikes | Warns when an address only resembles one you paid before |
| Typing mistakes | Refuses a mistyped address |
| Exchange notice | Says when an exchange will see who sent a payment |
| Sharing | Shows which exchange will see what, before you share a wallet with it |
| Network warnings | Warns when blocks are slow, a competing chain appears or you seem cut off |
| Fake networks | Refuses programs of another network and follows the chain with the most work |
| Pool check | The miner checks who a block pays, and the pool's fee, before it works on it |

For shops, services and exchanges, `frith-sdk` adds:

| | What it does |
|---|---|
| Confirm code | Every preview has a code, valid for ten minutes. Only this code sends the payment |
| Limited keys | A program gets a key that only reads, or one that pays up to a limit |
| Offline signing | The key that spends stays on a computer that is never online |
| Separate addresses | Each payer gets an address of their own, and nobody can link them |
| Web page block | Web pages open on the same computer can't send commands |

Nobody can protect you once someone has your 36 words. No one from Frith will ever ask for them.

## How exchanges work with Frith

An exchange must know whose deposit it received. Frith tells it that, and nobody else.

1. **Make an exchange wallet.** Tick "Exchange wallet" when you make a new wallet. It stays one for
   good and can pay any exchange. An ordinary wallet can't pay an exchange, so you can't reveal
   yours by mistake.
2. **Move coins into it** from your ordinary wallet. This is a private payment like any other.
3. **Pay the exchange.** It gives you an address that carries your customer number. The exchange sees
   the amount, the number and which exchange wallet paid. Your ordinary wallet stays unknown to it,
   and everyone else sees a payment like any other.
4. **Withdraw** to any wallet you like. The exchange knows the address it paid, but can't see what you
   do with the coins afterwards.

The proof in every payment contains a seal that names the sending wallet. Only an exchange wallet
hands over what opens it, and only to the exchange it pays. There is no master key that opens
the others.

An exchange may ask for more: to see all payments of your exchange wallet, or where the coins of a
payment came from. Both need your consent, and neither lets it spend your coins.
[For exchanges](docs/EXCHANGE_INTEGRATION.md) has the technical side.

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

## Start mining

[Get the miner](https://github.com/Frith-coin/frith-miner) and mine for a pool or through your own
node. Frith Pool, run by the maker of Frith, charges no fee. Its site opens in
[Tor Browser](https://www.torproject.org/download/):

    http://frip6qcrcuhfnajjywwababwy7puacccdcrmzbzvqjjpw5ezukzofzqd.onion

Its mining addresses are in the [miner's guide](https://github.com/Frith-coin/frith-miner#frith-pool).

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
