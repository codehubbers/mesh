# mesh goals

> **Status: draft.** Comes out of the [goals discussion](https://github.com/codehubbers/mesh/discussions/16), which grew out of [discussion 2](https://github.com/codehubbers/mesh/discussions/2). Argue with it there; change it by PR.

This document says what mesh is for, who it is for, what v0 promises, and what v0 explicitly does not promise. The non-goals are as binding as the goals: escaping one means writing a new document that argues why.

## Purpose

mesh is a network layer where every connection is end to end encrypted, no intermediary can read or tamper with traffic, and names belong to the community, not a company.

## Who it is for

- A journalist in a country that blocks VPNs, talking to their editor.
- A developer wiring two services together across networks they do not control.
- A small community (club, collective, research group) running its own corner of the network.

Deliberately not the first audience: mass market chat users, who have better options today.

One caveat belongs next to the first user. That journalist is where mesh is going, not someone who should rely on v0: v0 has no traffic camouflage and is fingerprintable, so it is not safe under active censorship or deep packet inspection until camouflage and multi-hop land.

## What v0 promises

v0 is a project milestone, not a wire version. As proposed in [ADR 0003](docs/adr/0003-v0-milestone-runs-on-wire-version-1.md), it runs on wire version 1, the internal test suite, so v0 is a prototype for testing the network and not a production release. Wire version 2 is the proposed first public suite.

- Reach another mesh node by name, with traffic unreadable by anyone in between.
- Work from two laptops behind home NAT, with zero infrastructure the project operates. Rendezvous and relay are capabilities any node can announce, not roles we grant; in the minimal test topology a third node, run by a participant, provides them.
- Content protection against everyone up to and including malicious relays, by default.
- A spec someone else can reimplement from. This is what keeps the Rust implementation from [ADR 0001](docs/adr/0001-rust-reference-implementation.md) a reference rather than the only implementation.

## What v0 does not promise

- Performance beyond a few Mbps.
- A global human-readable namespace (petnames only).
- Traffic that looks like something else (camouflage).
- Hiding that you run mesh at all.
- Anonymity. v0 protects what you say, not who you talk to, and timing correlation resistance against a global observer stays out of scope.
- Sybil resistance at public scale.
- Mobile and embedded targets. v0 is desktop and server only; the hardware idea stays a long-term thought.

## How we know v0 worked

Two nodes on different continents, both behind home NAT, with a third participant-run node acting as rendezvous and relay:

1. They exchange keys via out-of-band bootstrap.
2. They resolve each other's names.
3. They move a file that survives a rekey and a re-handshake partway through, plus a short outage across a rekey boundary (the case test vector 7 in the [wire format](WIRE_FORMAT.md) covers).
4. They do all of this from a spec someone else could reimplement from.

And the measurable part: two people who never touched the codebase bring nodes up in under 30 minutes using only the docs, from a cold start that runs zero project-operated nodes. If the setup needs something the project runs, the promise above is broken.

---

This document is licensed under [CC BY 4.0](LICENSE.docs).
