# mesh

An open, encrypted network protocol, built in the open by [codehubbers](https://github.com/codehubbers).

> **Status: early design.** The protocol is still being decided in [GOALS](GOALS.md), [THREAT_MODEL](THREAT_MODEL.md), [WIRE_FORMAT](WIRE_FORMAT.md) and [SUITE_2](SUITE_2.md), so this is the best time to shape it. The code so far is [`mesh-wire`](crates/mesh-wire), a codec for the fixed-size cell format, [`mesh-epoch`](crates/mesh-epoch), which seals and opens transport cells and handles replay and rekeying, and [`mesh-handshake`](crates/mesh-handshake), an in-memory Noise XX handshake. The handshake does not pass its keys to `mesh-epoch` yet, and there is no networking.

## The idea

mesh is a network layer where every connection is encrypted end to end and nobody in the middle can read or tamper with the traffic. It should run over the regular internet and also reach anonymity networks such as Tor and I2P. Names should be resolved by a system the community runs, not a single company.

Areas the project will cover:

- **Transport and routing:** how peers find each other and move packets.
- **Encryption:** key exchange, identities and forward secrecy.
- **Naming:** a community-run way to turn names into addresses.
- **Bridges:** reaching the regular internet, Tor and I2P.
- **Security research:** threat models, attacks on the design and how AI can help find them.

Hardware (dedicated devices) is out of scope for now. The protocol comes first.

## Get involved

1. Read and join the threads in [Discussions](https://github.com/codehubbers/mesh/discussions).
2. Say hi in **#mesh** on our Discord: https://discord.gg/NW2YZACf4k
3. Once the design settles, work will be tracked in [Issues](https://github.com/codehubbers/mesh/issues).

You don't need to be a cryptographer. Reading papers, comparing existing protocols, writing down threat models and asking hard questions all help.

## Verification

Machine-checkable models of the handshake invariants (cookie gate, byte accounting, allocation bounds) live in [verification/](verification/). They run with stock Z3. See issue [#20](https://github.com/codehubbers/mesh/issues/20).

## License

Code, including the Rust workspace and the conformance vector JSON files and schemas under `vectors/`, is licensed under the [Apache License 2.0](LICENSE). The [NOTICE](NOTICE) file carries attribution and travels with distributions.

Protocol documents (`THREAT_MODEL.md`, `WIRE_FORMAT.md`, `SUITE_2.md`, `GOALS.md`, `vectors/README.md`, and the files under `docs/`) are licensed under [CC BY 4.0](LICENSE.docs), so anyone can build a compatible implementation with attribution.

Contributions are made under the same terms and are certified with a DCO sign-off; see [CONTRIBUTING.md](CONTRIBUTING.md).
