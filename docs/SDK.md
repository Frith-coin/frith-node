# frith-sdk

The Rust library for building on Frith. It uses the node's own codec, wallet and verifier, and
reaches a node only through the node's control channel: post-quantum, on the node's
own machine, limited by the role of the control key the application holds.

A payment moves through four types, and only the last can be broadcast:

| Type | Made by | Holds |
|---|---|---|
| `Unsigned` | `Node::plan` (any wallet, including watch-only) or a plan file | Notes to spend, recipients, fee |
| `Reviewed` | `Unsigned::review(&Signer)` | The plan checked against the signing wallet: same network, change back to it; a `Review` to show |
| `Authorized` | `Reviewed::authorize(code)` | The plan after a person typed back its eight-digit code |
| `Proven` | `Signer::sign(Authorized)` | The proven, signed transaction, checked against the network's rules |

The code is a hash of the plan's exact bytes and the spend key, so a plan changed after
review is never signed, and whoever makes plans cannot search for two with the same code. Nothing in the chain of types can change a destination, amount or fee. A
`Signer` holds the spending key, prints as `keys: hidden`, and cannot be serialized.
For large balances it runs on a machine without a network; plans and signed
transactions travel as files (`Unsigned::from_bytes`, `Proven::bytes`).

```rust
let node = frith_sdk::Node::open("hot")?;              // watch-only wallet
let plan = node.plan(&[("frith1...", 25_000_000)]).await?; // 0.25 coins, in base units
let signer = frith_sdk::Signer::open("cold", password)?;
let reviewed = plan.review(&signer)?;
println!("{}", reviewed.review());                     // person reads, types the code
let tx = signer.sign(reviewed.authorize(&typed_code)?)?;
let id = node.submit(&tx).await?;
```

A payment spends at most two received amounts from one address. When it needs more,
`Node::plan` says to join them first. `Node::join(amount)` pays them together inside the wallet.
Call it again after each block until it sends nothing, then plan the payment. A watch-only wallet
cannot do this, so plan payments to its own address and sign them.

On a busy network, `Node::sending` lists the payments no block has yet, `Node::plan_with_fee`
sets the fee, and `Node::plan_faster` plans a waiting payment again at a higher one. Both spend
the same coins, so only one of the two can ever count. `Node::submit` keeps a payment that finds
the network full and sends it when there is room.

Other calls: `Node::status` (height, sync, minimum and current fee, warnings such as slow mining or
a competing branch), `Node::received` (amount, depth, `settled`, reference and, for
exchange addresses only, the sender), `Node::validate` (full and short addresses),
`Node::new_address` (a receiving address unlinkable to the wallet's others; receipts
report `address_index`), `Node::plan_publish` (publish the wallet's address for its short
form),
`Node::release` (free notes held by plans that will not be signed), and
`Node::command` for every other control command, as JSON. `Node::pools` lists known public
pools (`examples/pools.rs` in frith-sdk).
