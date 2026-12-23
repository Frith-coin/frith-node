# frith-node

Runs a full Frith node. No wallet, no open ports. Not independently audited.

## Run

Windows: open `frith-node.exe`. Linux: `./frith-node`. Stop it with Ctrl+C.

The first start connects to Tor, finds other nodes and downloads the chain.

    --datadir DIR          keep the chain in DIR
    --peer ID@HOST:PORT    connect to this node first
    --light                check less, sync faster
    --client               don't serve other nodes
    --verbose              print a status line every minute

The chain grows by up to 6.2 GB a day if every block is full. It is stored in
`%APPDATA%\Frith\node` or `~/.frith/node`; on the test network in `Frith-test` or
`.frith-test`.
