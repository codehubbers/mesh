# mesh suite 2: hybrid key establishment

> **Status: draft.** This comes out of the [post-quantum discussion](https://github.com/codehubbers/mesh/discussions/18). It is a design for review, not a frozen cryptographic specification or an implementation recommendation yet.

This document builds on [WIRE_FORMAT.md](WIRE_FORMAT.md) and [THREAT_MODEL.md](THREAT_MODEL.md). It proposes a first public handshake suite that does not depend on one hardness assumption, plus a more conservative suite for people willing to pay a much larger bandwidth cost.

The goal is defense in depth: breaking one component should not be enough to recover a session key. This is not a claim that current ML-KEM parameters are practically broken, that quantum attacks are imminent, or that a hybrid handshake fixes implementation bugs, endpoint compromise, traffic analysis, or identity recovery.

## 1. Suite selection

The existing rule still holds: the version byte selects a complete parameter set. There is no algorithm negotiation.

- **Version 1 is an internal interoperability and test suite.** Its classical-only Noise handshake is useful for testing framing, sessions, and rekeying, but it must not be presented to users as the production suite.
- **Version 2 is the proposed first public suite.** It uses the default hybrid construction below.
- **A conservative hybrid uses a different version number.** It is not a runtime fallback from version 2.
- Unknown versions, patterns, and capabilities fail closed. A peer must never silently remove the post-quantum component or fall back to version 1.
- The suite name, version, Noise pattern, and parameter set are bound into the Noise prologue or pattern identity and into the handshake transcript. A PSK profile is explicitly configured on both sides, never negotiated during the handshake.

Moving a suite between internal testing and public use requires a new version if any wire-visible behavior changes.

This deliberately supersedes the earlier suggestion in [discussion #13](https://github.com/codehubbers/mesh/discussions/13) that version 1 ships unchanged as classical Noise. No release exists yet, so making the first public suite hybrid leaves no recorded user traffic behind on a classical-only release.

## 2. Proposed suites

### Default: version 2

| Component | Proposal |
| --- | --- |
| Classical key agreement | X25519 |
| Post-quantum KEM | ML-KEM-1024 |
| Symmetric encryption | ChaCha20-Poly1305 |
| Hash and key schedule | Noise with BLAKE2s |
| Ephemeral keys | Fresh X25519 and ML-KEM keys for every handshake |
| Optional extra secret | Pairwise 32-byte PSK, using an explicitly configured Noise PSK profile |

ML-KEM-1024 is chosen for security margin while keeping handshake material to roughly 1.5 KB per public key or ciphertext. Its 1568-byte public key and 1568-byte ciphertext each need two cells, even with the 1172-byte sealed payload available in each cell. Whether that is manageable on lossy paths is an expectation to measure, not a performance result.

### Conservative alternative: separate version

| Component | Proposal |
| --- | --- |
| Classical key agreement | X25519 |
| Primary post-quantum KEM | FrodoKEM-976 |
| Optional third component | HQC-256, only after its final standard and the exact parameter set are fixed |
| Symmetric encryption and hash | Same as version 2 |

FrodoKEM-976 uses unstructured lattices, giving the conservative suite a different mathematical foundation from ML-KEM. The cost is substantial: its public key is 15632 bytes and its ciphertext is 15744 bytes. Each is roughly 14 cells before fragmentation overhead.

HQC adds a code-based assumption, but NIST selected it as a backup to ML-KEM, not as a replacement, and its final standard is still pending. It therefore belongs in the conservative design discussion rather than the default suite. An HQC-256 ciphertext is approximately 14.4 KB, or roughly 13 cells before overhead.

Both suites are hybrids. The conservative suite is not automatically more secure in every respect: larger handshakes create more loss, latency, implementation surface, and denial-of-service pressure. We need measurements before recommending it for constrained links.

## 3. Combining the shared secrets

The final secret must depend on every required component and on the complete handshake transcript. A conceptual combiner is:

```text
secret = BLAKE2s(
    "mesh-suite2" ||
    suite_version ||
    x25519_secret ||
    kem_secret_1 ||
    [kem_secret_2] ||
    [psk] ||
    handshake_transcript
)
```

Every secret and the transcript must be separately length-prefixed and consumed in exactly the order shown above. Optional inputs need explicit presence tags rather than disappearing from the concatenation. The transcript itself needs a canonical encoding and covers the suite and pattern identifiers, all public keys, KEM ciphertexts, cookies, nonces, and handshake payloads required by the final Noise pattern. The resulting secret is input to the Noise key schedule, not a raw transport key used directly by an AEAD.

The required property is simple: if at least one required key-establishment component remains secure, learning the other component secrets must not reveal the final session keys. Binding the transcript also prevents the same component secrets from being reused under a different suite or handshake context.

This pseudocode is **not** a new KEM definition. Before freezing the specification we should either adopt a concrete, reviewed hybrid KEM and combiner or obtain cryptographic review of the Noise-specific composition. [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) is useful prior art for a concrete X25519 plus ML-KEM construction and a fixed, labeled combiner. It is not a drop-in description of this Noise handshake, and the TLS `X25519MLKEM768` group is a different construction that must not be treated as interchangeable with X-Wing.

Every suite needs public known-answer tests covering the combiner, transcript encoding, key schedule, and generated transport keys.

## 4. Multi-cell handshake

The 1200-byte cell size and cell header stay unchanged. Bytes 28 to 1199 provide 1172 bytes of sealed payload per cell before authentication and fragmentation overhead. The cell counts above are therefore lower bounds; exact counts must be calculated from the encoded flights. Fragmentation is a handshake-layer concern, not a new general-purpose transport protocol.

### Fragmentation and reassembly

- Reassembly happens above the transport and below or alongside Noise handshake-message processing. Relays and the ordinary data path do not need to understand KEM artifacts.
- Each reassembly state has a versioned limit for total bytes, fragment count, concurrent handshakes, and lifetime. Declared lengths that exceed the limit are rejected before allocation.
- Overlapping, duplicate, out-of-order, truncated, and overflowing fragments have explicit rules. Invalid input drops the handshake state rather than extending its limits.
- Incomplete states expire quickly and stale states are evicted under memory pressure.
- Fragments use the existing handshake reliability mechanism: stop-and-wait retransmission, exponential backoff with jitter, and a bounded retry count. This does not add reliability to ordinary transport cells.

### Cookie and amplification budget

A responder must not allocate a multi-cell reassembly buffer merely because an unverified source sent a fragment.

1. The initiator starts with a single-cell handshake initiation.
2. The responder replies to an initiation cell with at most one cell containing a short-lived cookie, and may drop initiations under a global rate limit. Until that source returns a valid cookie, the responder sends it nothing else and never retransmits a cookie cell; if the cookie is lost, the initiator retransmits its initiation. Before a valid cookie the responder keeps no per-source state: it computes the cookie reply statelessly, and the global rate limit is the only state an initiation cell can change.
3. Only after the initiator returns a valid cookie may the responder allocate bounded reassembly state and continue the handshake.
4. Until the source is verified, the responder's total bytes sent must never exceed the bytes received from that source. Steps 2 and 3 keep this budget by construction: before verification the responder sends at most one cookie cell per initiation cell received, and no handshake, acknowledgement or retransmitted cells. Every cell is 1200 bytes, so one cookie cell for each initiation cell keeps the bytes sent at or below the bytes received; dropping initiations under the rate limit in step 2 only lowers the bytes sent.

In this section a source is *verified* once it has returned a valid cookie.

After verification the initiator still pads its flights. When the responder's expected post-quantum flight is larger than the initiator's next flight, the initiator adds dummy handshake cells until its flight covers the expected response. The required padding target is fixed by the suite and flight type rather than chosen dynamically. This keeps the handshake property from [WIRE_FORMAT.md](WIRE_FORMAT.md#padding) that a responder never sends more bytes than it received, for every flight and not only before verification. Responder retransmissions count too: until the handshake completes, the responder resends a flight only in response to a retransmitted initiator flight, never on its own timer. The responder tracks `bytes_received` per source until the handshake completes and refuses to emit cell `N+1` until incoming initiator cells cover that cell's byte budget. These padding cells have no additional handshake semantics.

Initiator padding and the cookie solve different problems: the cookie establishes return reachability before any reassembly allocation or handshake output, while padding keeps every responder flight no larger than the initiator flight that caused it. After verification a spoofed source can no longer use the responder as a reflector, but padding still makes an initiator spend as many bytes as the post-quantum flights it triggers. Neither replaces the other. [ADR 0004](docs/adr/0004-strict-cookie-gate.md) proposes this strict ordering to resolve [issue #28](https://github.com/codehubbers/mesh/issues/28).

The cookie is stateless at the responder (step 2). It can contain a timestamp and an authentication tag computed with a rotating local secret over the observed source endpoint, suite, initiation nonce or digest, and expiry. A cookie proves return reachability for that endpoint during a short window; it does not authenticate a mesh identity and must not become a long-lived tracking token.

The exact cookie lifetime, secret rotation, treatment of address changes, and reassembly limits need testing over UDP, relays, Tor, and constrained links.

## 5. Optional PSK mode

Two peers that already know each other may configure a pairwise, uniformly random 32-byte PSK out of band, for example by showing a QR code or exchanging it in person.

- Use the Noise `psk` modifier with a deliberately chosen token position. `IKpsk2` is prior art, not an automatic choice for the hybrid pattern.
- The PSK profile and token position are part of the fixed pattern identity. There is no fallback to a non-PSK handshake when authentication fails.
- Enforce the Noise validity rule: after processing a PSK, a party must not send encrypted data unless it has already sent an ephemeral public key. Test this rule explicitly rather than assuming every Noise library enforces it.
- A PSK adds another secret to the key schedule. It does not replace X25519 or the KEM component.

A PSK protects only the pair that holds it. It does not provide introductions to strangers, a global identity system, naming, revocation, or recovery from a lost key.

## 6. Identity and naming records

Session confidentiality and long-term identity are separate problems.

Suite 2 proposes an Ed25519 signing public key as a new compact 32-byte mesh address. No merged document currently defines that address key; this is part of the proposal, not an existing wire-format fact. Replacing every address with a large hash-based public key or signature would break the compact model and put an unnecessary cost on ordinary routing and sessions.

Add an infrequently updated, canonically encoded identity document that:

- binds the proposed Ed25519 address key, the existing X25519 Noise static key, and one or more post-quantum identity keys;
- is signed by both the Ed25519 and post-quantum signing keys;
- has explicit creation, expiry, sequence, rollover, and revocation rules; and
- can be pinned or cached by peers and referenced by signed naming records.

The Ed25519 and X25519 keys are separate key objects, not silently converted or reused. The document signatures authenticate the X25519 static key binding, while the Noise handshake proves possession of that static key. Together those steps bind the compact address and identity document to the session peer.

A hash-based signature scheme such as SLH-DSA is a candidate for these rare records. Large post-quantum signatures must not be required on every packet or every session handshake.

Dual signatures do not magically solve first contact or recovery. If the classical key is broken before a peer has a trusted prior document, a newly presented document may not prove continuity. Document history, pinning, rollover, revocation, and naming-record verification remain design work.

## 7. Implementation and test requirements

A suite is not ready to ship until all of the following are true:

- Use maintained, audited implementations of X25519, ML-KEM, FrodoKEM, HQC when applicable, ChaCha20-Poly1305, and BLAKE2s. No handwritten primitives or unreviewed combiners.
- Generate fresh ephemeral KEM keys for every handshake. Reused encapsulation keys are forbidden because they magnify the impact of decapsulation and implicit-rejection bugs.
- Test the full Fujisaki-Okamoto re-encryption and comparison path, including malformed ciphertexts and implicit rejection. Do not let optimized comparison code skip required checks.
- Enforce Noise PSK validity rules and reject mismatched pattern names, suite identifiers, and downgrade attempts.
- Require constant-time secret-dependent operations and clear secret material when it is no longer needed, within the guarantees of the implementation language and runtime.
- Publish known-answer tests for each primitive, the combiner, Noise key schedule, canonical transcript, and final transport keys.
- Test fragmentation with loss, duplication, reordering, overlap, overflow, stale cookies, replayed cookies, retries, timeouts, and memory-pressure eviction.
- Measure handshake completion time, bytes on the wire, amplification ratio, memory use, and failure rates over lossy UDP, relays, Tor, and constrained links.

Recent cryptographic implementation failures are a reminder that a sound algorithm is not enough. In particular, test suites should include regressions for incomplete Fujisaki-Okamoto comparisons such as the issues described in CVE-2026-6330 and CVE-2026-10097, and for missing Noise PSK validity enforcement such as CVE-2026-24785.

When this suite ships, the primitive assumptions and confidentiality rows in [THREAT_MODEL.md](THREAT_MODEL.md) must be updated at the same time. Until then, this document makes no change to the project's shipped security claims.

## 8. Open questions

These are required future specification work, not settled details that an implementer should guess.

- What exact Noise pattern and token sequence composes classical ephemeral DH, a post-quantum KEM, and the existing IK or XX identity flows?
- What exact domain-separation labels and transcript and anti-downgrade inputs does the combiner use? Should we adopt a concrete CFRG hybrid KEM directly, or define a Noise-specific transcript combiner and obtain independent review?
- Where exactly does the optional PSK token go, and how are base and PSK profiles assigned version or pattern identifiers?
- What numeric starting caps should bound fragments per message, per-peer and global reassembly bytes, and concurrent states? Is the cap on concurrent handshakes per source or global? What cookie lifetime, rotation, retry, and invalidation rules survive real network conditions while preserving the requirement that responder bytes never exceed received bytes in any handshake flight?
- May one valid cookie reopen reassembly state after that state was dropped, and how often within the cookie's lifetime?
- What canonical identity-document format and document history should we use, and how do rollover, revocation, partial signature failure, signature stripping, and downgrade attempts behave when one signing system fails?
- Does the conservative suite need HQC as a third component, and what final standard and parameter set would allow it to graduate from this draft?
- What do the default and conservative suites cost over Tor and constrained links, and is the added diversity worth the extra handshake loss and latency?

Machine-checkable cookie, allocation, and resource-invariant models are tracked in [issue #20](https://github.com/codehubbers/mesh/issues/20). Reviewed results should be cross-linked here once confirmed; this draft does not select an external verification tool or CI dependency.

## References

- [Noise Protocol Framework: PSK modifier and validity rules](https://noiseprotocol.org/noise.html#the-psk-modifier)
- [NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://doi.org/10.6028/NIST.FIPS.203)
- [CFRG X-Wing draft](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)
- [FrodoKEM](https://frodokem.org/)
- [HQC](https://pqc-hqc.org/)
- [NVD: CVE-2026-6330, wolfSSL ML-KEM comparison on ARM64 NEON](https://nvd.nist.gov/vuln/detail/CVE-2026-6330)
- [NVD: CVE-2026-10097, wolfSSL ML-KEM comparison on AVX2](https://nvd.nist.gov/vuln/detail/CVE-2026-10097)
- [NVD: CVE-2026-24785, Clatter Noise PSK validity enforcement](https://nvd.nist.gov/vuln/detail/CVE-2026-24785)
- [mesh discussion #18](https://github.com/codehubbers/mesh/discussions/18)

---

This document is licensed under [CC BY 4.0](LICENSE.docs).
