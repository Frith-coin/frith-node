# Security

Frith is new and has not been independently audited. Don't hold more than you can afford to lose.

## Known limits

- **Small network.** Someone with more mining power than everyone else can rewrite recent
  blocks. This is easiest while few people mine, and mining power can be rented. Wait for more
  blocks before trusting a large payment. The wallet waits longer when blocks slow down or a
  competing chain appears.
- **Tor is not post-quantum.** Someone who records traffic now and later has a quantum computer
  could learn which computers talked to which nodes and when, but not amounts, recipients or
  messages. Someone watching both ends of a Tor connection can link them.
- **Hidden amounts.** The proofs are what stops anyone from making coins out of nothing. If the
  proof system or its code had a flaw, new coins could appear without being noticed. Tests cover
  each rule, but no outside expert has checked them.
- **The proof's quantum security is an estimate.** It comes from published results, not from a
  proof written for these exact settings.
- **Your computer.** Malware on it can show a false address or take your password. For large
  amounts, sign on a computer that is never online ([SDK.md](SDK.md)).
- **Lost words.** Without the 36 words, or the wallet file and its password, the coins are gone.
- **Pools.** A PPS+ pool owes its miners between blocks. If it stops, the unpaid balance is
  lost.
- **Founder coins.** 2 million coins, 9% of the supply, go to the founder and two co-founders
  over 4 years. Their wallets are set in the network file.
- **New nodes.** Anyone can host the meeting points. A new node checks how much work the chain
  it was given holds, but an attacker with enough mining power could still mislead it.

## Report a problem

Please report security problems privately, with "Report a vulnerability" on the Security tab
of the repository, and not in a public issue. For everything else, open an issue.
