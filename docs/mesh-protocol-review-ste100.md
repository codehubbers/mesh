# Mesh Protocol Review and Threat Model Revision

## Document control

| Item | Value |
| --- | --- |
| Document title | Mesh Protocol Review and Threat Model Revision |
| Document type | Security and protocol design review |
| Status | Proposed design direction |
| Deployment status | Not ready for implementation |
| Issue | 0.1 |
| Date | 2026-12-10 |
| Source design | Mesh threat model and wire format drafts |
| Language profile | ASD-STE100 Issue 9 style |

This document uses ASD-STE100 Issue 9 writing practices.[7][8]
It is not a formal ASD-STE100 certification.
It is a protocol design review.

## Normative authority and change control

This review is the single candidate source for the proposed v1 design direction.
`THREAT_MODEL.md` and `WIRE_FORMAT.md` remain historical drafts.
They are source inputs, not implementation specifications.
Do not implement a behavior from one draft when this review gives a different v1 direction.
The deployment status remains **Not ready for implementation**.

The future implementation specification must replace this review or mark it as normative.
It must not silently combine values from the source drafts and this review.

### Normative change table

| Topic | Source drafts | Proposed v1 direction | State |
| --- | --- | --- | --- |
| Cell layout | 1200 bytes is a starting point or v0 value.[1][2] | Every v1 cell is exactly 1200 bytes. | Selected |
| Relay context | Destination key prefix and relay hint.[2] | Opaque relay token with bounded scope and expiry. | Selected |
| Handshake | Noise patterns and fixed cells. | Explicit handshake grammar and first-flight rules. | Blocked |
| Reliability | Stop-and-wait candidate. QUIC is later.[2] | QUIC or equivalent transport behavior. | Selected direction |
| Rekeying | Lockstep language and per-direction draft text.[1][2] | Independent directional epochs with wire-driven receive state. | Selected direction |
| Transport fallback | UDP-only v0. TCP is planned.[1] | TCP ingress fallback with the same fixed-cell framing. | Selected direction |

## Purpose and scope

This document reviews the mesh threat model and the mesh wire format.[1][2]
It also compares related network protocols.
The review proposes a safer and clearer protocol direction.

The review covers these subjects:

- peer identity
- session keys
- fixed-size cells
- direct UDP paths
- relay paths
- TCP ingress
- NAT traversal
- data reliability
- route control
- naming and bootstrap
- Sybil pressure
- traffic analysis
- operational recovery

This review does not define production packet code.
It defines security goals, protocol rules, and test obligations.

## Normative language and terminology

The word MUST defines a mandatory protocol requirement.
The word SHOULD defines a recommended requirement.
The word MAY defines an allowed implementation choice.

Keep code identifiers and wire values unchanged.
Use one technical noun for one protocol item.
Define an abbreviation before its first use.
Use American English spelling for explanatory text.

The main project terms are:

- **cell:** one fixed-size wire unit
- **session:** one authenticated directional key state
- **epoch:** one key interval within a session
- **relay token:** one opaque forwarding capability
- **path:** one direct or relayed network route
- **guard:** one persistent first-hop relay or peer
- **bootstrap bundle:** one signed set of initial peer records

## Executive decision

The current design has a strong small-core direction.
It uses one cipher suite, fixed-size cells, end-to-end sealing, and versioned parameters.[1][2]

The protocol must not claim anonymity.
A single relay can see both endpoint addresses.
The relay sees timing and volume.
A global observer can still correlate timing and volume.[1][2]

> **WARNING:** The baseline protocol does not provide anonymity.
> A relay can see both endpoint addresses, timing, and volume.


The first implementation should keep the protocol small.
It should also remove several unsafe ambiguities.

The recommended direction is:

1. Keep Noise IK and XX.
2. Keep one fixed cipher suite per version.
3. Keep fixed-size cells.
4. Keep the on-wire nonce and replay window.
5. Keep single-hop relay support.
6. Replace per-cell public-key prefixes with opaque relay tokens.
7. Use QUIC or equivalent transport behavior for reliable data.
8. Add handshake cookies and resource limits.
9. Bind direct-path upgrades to the existing session.
10. Treat TCP as ingress fallback, not camouflage.
11. Treat invites and guards as risk reduction, not Sybil proof.
12. Add explicit metadata privacy profiles.

The protocol should ship as a secure overlay.
It should not ship as a complete anonymous mesh.

## Critical findings

The draft has six blocking specification defects.

1. No single document is authoritative for the proposed v1 direction.
2. The relay format does not define a valid byte budget.
3. The first XX handshake message cannot use transport-cell AEAD rules.
4. The record cipher profile does not define byte-compatible ciphertext.
5. The record layer does not define nonce and replay operations.
6. Count-triggered rekeying can skip more than one epoch.

These defects can cause interoperability failures or permanent session loss.
The implementation must resolve them before interoperability testing.

The relay format must distinguish an outer envelope from an inner record.
A nested 1200-byte cell cannot fit inside a 1172-byte sealed field.
The specification must define exact sizes, tags, padding, and authentication scope.

The handshake format must distinguish handshake messages from transport records.
The first XX flight has no established transport cipher state.
The document must state which bytes are unauthenticated on that flight.

The record layer must define replay checks, key selection, AEAD verification, and state commit.
It must define these operations for concurrent and reordered packets.

The epoch design must define recovery after complete epoch loss.
A receiver must not wait for the hourly re-handshake after a valid epoch gap.

## Security objectives

The protocol has these security objectives.

### Content confidentiality and integrity

The destination must authenticate every accepted cell.
The relay must not read the sealed payload.[1][2]

Header fields must be authenticated as associated data.
A changed header must fail authentication.[2]

### Peer authentication

A peer identity is a public key.
A signed record maps a local name to that key.[1]

The protocol must separate identity from network location.
An address change must not change the peer identity.

### Forward secrecy and compromise limits

Each handshake must use fresh ephemeral Diffie-Hellman values.
An empty first IK payload avoids non-forward-secret early data.[1][2]

A rekey limits exposure of earlier traffic.
A full re-handshake limits exposure after a live key leak.[1]

The protocol must state the remaining exposure window.
A scheduled re-handshake does not repair a stolen identity key.

### Compromise cases

Separate these compromise cases in the threat model:

- traffic-key exposure
- long-term identity-key exposure
- active endpoint compromise
- lost or stolen device

A fresh handshake can limit past traffic-key exposure.
It cannot remove future impersonation after identity-key theft.
An active endpoint can observe plaintext before encryption.
A lost device requires revocation, rotation, backup, and recovery.

### Replay and reordering resistance

The nonce must remain monotonic within a directional session.
The receive side must use a sliding replay window.[2][9]

The receiver must authenticate a new epoch before state mutation.
A forged future epoch must not advance the session.[2]

### Length and fingerprint limits

Every cell must have the selected versioned size.
This rule limits packet-length leakage.[1][2]

Fixed size does not hide timing or total volume.
The protocol must state this limit clearly.[1][2]

### Reachability

The protocol should try a direct UDP path first.
It should use a relay when direct delivery fails.

NAT traversal needs rendezvous and reachability checks.
Relay-assisted hole punching is a proven design pattern.[15][16]

### Route and control integrity

A peer must not accept unauthenticated route control.
The protocol must define route freshness and loop handling.

Babel provides useful loop-avoidance concepts for future routing.[10]
The mesh protocol must not copy Babel without a threat analysis.

The control plane must authenticate route advertisements.
It must define sequence numbers, expiry, feasibility, and hysteresis.
It must reject stale or replayed route state.
It must rate-limit route changes from one peer.

### Operational recovery

A user must be able to rotate a key.
A user must be able to remove a lost device.
A user must be able to restore a trusted identity.

A lost identity key is a lost identity in the current design.[1]
This is an operational security gap.

The implementation must define recovery for:

- relay disappearance
- NAT rebinding
- device sleep and wake
- process restart
- simultaneous re-handshake
- failed key rotation

Each recovery path must define commit, abort, retry, and replay behavior.

## Adversaries and assumptions

The current threat model is a draft proposal with a separate implementation review.[1][6]

| ID | Adversary | Capability | Main risk |
| --- | --- | --- | --- |
| A1 | Local active attacker | Observe, drop, delay, and inject packets | Session disruption and replay |
| A2 | ISP or national operator | Block protocols and observe large traffic sets | Censorship and correlation |
| A3 | Malicious relay | Observe endpoints, timing, and volume | Metadata collection and denial of service |
| A4 | Sybil operator | Run many nodes and attract routes | Eclipse and route capture |
| A5 | Global passive observer | Correlate many links | Traffic confirmation |
| A6 | Stolen device or key | Use identity material after theft | Impersonation and data exposure |
| A7 | Malicious bootstrap source | Supply false peers or routes | Controlled network view |
| A8 | Valid but malicious peer | Use a real identity to abuse resources | Storage, CPU, and relay abuse |
| A9 | Colluding relays | Share endpoint, timing, and path data | Traffic correlation and route capture |
| A10 | Global active attacker | Shape, drop, and trigger fallback traffic | Path steering and availability loss |

The protocol relies on these assumptions.

1. The cryptographic primitives remain secure.
2. The endpoint device is not compromised.
3. At least one usable path is not fully controlled by the attacker.
4. The user validates the trust root for a peer name.
5. The implementation protects secret state in memory.

The honest-path assumption needs a strict limit.
It does not prove that a peer can discover the honest path.
A Sybil operator can hide an honest path through route selection.

## Design debate

A devil's-advocate review challenged the current design.
The review focused on failure cases, not on feature count.
The following decisions answer the strongest objections.

### Debate: stop-and-wait data reliability

The draft leans toward stop-and-wait acknowledgements.[2][5]

**Devil's-advocate position:**

Stop-and-wait wastes bandwidth on paths with delay.
It also makes one lost cell stall the stream.
A relay path can make this problem worse.

**Decision:**

Use QUIC or equivalent transport behavior for reliable data.
Stop-and-wait is permitted only for bounded control exchanges.

The transport should include:

- one inner packet number, separate from the outer cryptographic nonce
- one cumulative acknowledgement
- one bounded selective-acknowledgement range or bitmap
- one receive-credit value
- retransmission with exponential backoff and jitter
- per-session pacing
- per-peer resource limits


### Debate: public-key prefixes in relay cells

The draft uses a destination key prefix and a relay hint.[2]

**Devil's-advocate position:**

The prefix gives the relay a stable destination label.
The label can link sessions and expose identity relationships.
The prefix also couples data forwarding to key representation.

**Decision:**

Use an opaque relay token for data cells.
Use a separate setup message to create the token.

The token should have these properties:

- 16 random bytes
- one relay scope
- one session or lease scope
- an expiry time
- a bounded idle lifetime
- no public-key material

The relay maps the token to an egress connection.
The relay does not need the destination public key for each cell.
The payload remains end-to-end sealed.

The token does not hide endpoint addresses.
It reduces stable destination labeling.
This change requires a versioned wire-format update.

### Debate: TCP as censorship resistance

The transport discussion identifies TCP as an ingress fallback.[5]

**Devil's-advocate position:**

TCP does not make mesh traffic look like HTTPS.
A censor can still fingerprint the fixed cell pattern.

**Decision:**

Call TCP a transport fallback.
Do not call TCP a camouflage transport.

The TCP fallback should:

- use fixed-size cell reads
- use fixed-size cell writes
- avoid a per-record length prefix
- enforce an idle timeout
- cap buffered cells per source
- close after repeated framing errors

A future camouflage transport needs its own format.
It may use TLS, WebSocket, or another approved carrier.
Its framing must not change the inner cell rules.[5]

### Debate: sticky guards and Sybil resistance

The threat model proposes invite policy and sticky guards.[1]

**Devil's-advocate position:**

Sticky guards reduce churn.
They do not prove that a guard is honest.
A small community may have few independent operators.

**Decision:**

Treat guards as an attack-cost measure.
Do not treat guards as a Sybil guarantee.

The client should record path diversity.
The client should show when all paths share one operator.
The client should not convert this value into a security promise.

Future multi-hop routing needs independent trust domains.
It also needs a route-eclipse test plan.

### Debate: cover traffic and global observers

The current design leaves cover traffic off by default.[1][2]

**Devil's-advocate position:**

Fixed packet size does not stop timing correlation.
Two relays do not stop a global observer.
Low-latency onion routing has the same basic limit.[18]

Loopix-style cover traffic and mixing can reduce correlation.
They add delay, bandwidth, and battery cost.[19]

**Decision:**

Keep cover traffic off in the baseline profile.
Add explicit privacy profiles.

| Profile | Behavior | Claim |
| --- | --- | --- |
| Standard | Fixed cells and jittered retries | Hides length only |
| Balanced | Low-rate dummy cells and burst smoothing | Reduces simple observation |
| High | Constant-rate sending and mixing | Higher cost, no anonymity promise |

The high profile needs separate measurements.
It must not be enabled by a hidden default.

### Debate: rekey timer and packet loss

The wire format uses sender-driven epochs and monotonic nonces.[2]

**Devil's-advocate position:**

A timer can advance during an outage.
A receiver may not see the first cell of an epoch.
A receiver may waste CPU on forged future epochs.

**Decision:**

Keep the current monotonic nonce design.
Keep forward epoch jumps capped at one.
Keep receiver state changes after AEAD success only.
Keep the previous-key grace cap bounded.
The design discussion identifies rekey drift after packet loss as an open issue.[4]

The protocol must use independent directional epochs.
The sender owns the count and timer for one direction.
The receiver follows authenticated packets for that direction.
The specification must remove conflicting lockstep language.

The receiver may derive forward only within a bounded work limit.
A larger epoch gap must trigger authenticated resynchronization or re-handshake.
The receiver must not wait for the hourly re-handshake after a valid gap.

The implementation must test every boundary case.
The test list in this document is mandatory for v1.

### Debate: signed bootstrap lists

The bootstrap question remains open.[3]

**Devil's-advocate position:**

A signed list can create one control authority.
A compromised signer can direct every new node.

**Decision:**

Support several user-trusted bootstrap bundles.
Each bundle must include an expiry and sequence number.
The client must reject expired or older bundles.

The protocol must not embed one global bootstrap authority.
Bootstrap trust remains a local policy decision.

### Debate: hourly re-handshake over a relay

The threat model schedules a full re-handshake every hour.[1][2]

**Devil's-advocate position:**

A relay path can drop handshake messages.
A hard session timeout can cause avoidable outages.

**Decision:**

Treat the hourly time as a re-handshake start time.
Do not tear down the current session immediately.
Retry the new handshake with bounded backoff.

The implementation must define a maximum session age.
The value must be versioned and measured.

## Recommended protocol direction

The protocol should have four separated layers.

| Layer | Responsibility | Must not do |
| --- | --- | --- |
| Identity | Public keys and signed names | Select network paths |
| Session | Noise keys and epochs | Trust relay metadata |
| Path | Direct, relay, and transport state | Change peer identity |
| Application | Data, acknowledgements, and streams | Reuse nonce state |

This separation follows useful patterns from WireGuard and Yggdrasil.[9][11]
Cjdns and libp2p provide additional overlay patterns.[13][14]
The mesh protocol should use one state machine per layer.

| Layer | States that need conformance tests |
| --- | --- |
| Identity | unknown, known, rotated, revoked |
| Handshake | idle, cookie pending, negotiating, established, failed |
| Record | current epoch, candidate epoch, grace, reset |
| Path | relay, probing, direct, failed over |
| Bootstrap | absent, accepted, expired, rotated |

A state transition must name its input and its output.
A failed transition must leave the prior state valid.

## Deep research synthesis

The research compared secure tunnels, encrypted overlays, routing protocols, relay systems, and anonymity systems.
The sources agree on several design patterns.

| Reference | Transferable pattern | Boundary |
| --- | --- | --- |
| WireGuard | Per-direction counters, replay windows, cookies, and one versioned suite.[9] | It is not a relay or anonymity protocol. |
| Yggdrasil | Separate stable identity from changing routes and path caches.[11][12] | Forwarders still see routing metadata. |
| cjdns | Separate routing, forwarding labels, and cryptographic sessions.[13] | Framing overhead can reduce the usable MTU. |
| libp2p | Use relay reservations, expiry, quotas, and relay-assisted path upgrades.[29][30] | Hole punching remains best effort. |
| Babel | Authenticate route control and use freshness, feasibility, and hysteresis.[10] | Base Babel does not secure route advertisements. |
| DERP | Use encrypted relay fallback while attempting a direct path.[17] | A relay can still observe endpoints and traffic patterns. |
| QUIC multipath | Treat path changes as validated migration with old-path fallback.[28] | It does not solve relay trust or traffic analysis. |
| Tor | Use fixed cells, guards, path constraints, and optional padding.[18] | Low-latency systems remain vulnerable to global correlation. |
| Loopix | Use cover traffic and mixing for stronger metadata protection.[19][32] | The cost includes delay, bandwidth, and battery use. |

The strongest consensus is architectural separation.
Identity, handshake, records, paths, routing, transport, and bootstrap need separate state machines.

The strongest contradiction is transport scope.
A small custom reliable layer is easy to describe but hard to make fair and loss tolerant.
QUIC already defines the required transport behaviors.[21][22]

The safest v1 choice is narrow.
Use the custom format for authenticated records and relay control.
Use QUIC or equivalent behavior for reliable application data.
Do not invent a second congestion-control protocol.

## Feynman explanation

Explain the protocol as if you teach it to a child.
Use the question, "Can I explain it to a child?"

1. Each peer has a stable identity key. Each user can assign a local name to that key. The local name does not prove a real-world identity.[1]
2. Peers authenticate with Noise IK when the peer key is known and Noise XX when it is not known.[1][2]
3. Fresh temporary values derive directional session keys during the handshake.
4. The sender divides each logical record into one or more fixed-size outer cells.
5. The encrypted inner record can use one cell or span several cells.
6. A relay forwards cells with an opaque token. It cannot decrypt a valid end-to-end payload.[1][2]
7. The receiver selects the directional key, checks the nonce and replay window, verifies the header and payload, and then commits state.
8. The receiver rejects duplicate and unauthenticated cells.
9. Reliable application data uses QUIC or equivalent transport behavior. It acknowledges data, recovers loss, controls congestion, paces traffic, and enforces receive credit.[21][22]

The relay can still see both relay connection endpoints.
It can also see timing, total volume, or burst shape.[1][2]
Fixed-size cells hide the length of each cell.
They do not hide the number of cells, total volume, timing, or burst shape.
The baseline therefore makes no traffic-analysis or anonymity claim.[1][2]

Every rule needs a plain-language purpose and a precise protocol definition.
If either part is missing, the rule is incomplete.

### Plain terms

- **Noise:** a handshake framework that authenticates peers and derives session keys.
- **Authenticated encryption:** encryption that also detects changed data.
- **Epoch:** one key interval within a session.
- **Replay window:** a remembered range used to reject repeated or stale counters.
- **Maximum transmission unit:** the largest envelope that a path can carry without IP fragmentation.
- **Network address translation:** a gateway function that changes address and port mappings.
- **QUIC-class behavior:** acknowledgements, loss recovery, congestion control, pacing, and flow control.
- **Sybil attack:** an attack that uses many false identities to gain influence.
- **Cover traffic:** extra traffic sent to reduce simple timing and volume clues.

### Identity and naming



Use a public key as the stable peer identity.
Use petnames as local name records.[1]

Add these fields to a signed name record:

- subject public key
- owner or issuer key
- sequence number
- expiry time
- successor key, when rotating
- revocation marker, when needed

A client must reject a record with an older sequence number.
A client must reject a record after its expiry.

Key backup needs a user-facing procedure.
The procedure must not export an unprotected private key by default.

A petname is a local label, not proof of a real-world identity.
A key change must show a clear user warning.
A successor key must carry a signed continuity record.
A revoked key must not regain trust through an older record.

### Handshake

Keep Noise IK when the peer key is known.
Keep Noise XX when the peer key is not known.[1][2]

Keep the first IK payload empty.
Do not add 0-RTT data without a separate threat row.

Add a stateless handshake cookie.
Use the cookie before allocating large handshake state.

Apply these handshake limits:

- per-source token bucket
- per-destination token bucket
- bounded incomplete sessions
- bounded response size
- no response to invalid framing
- no response to expired cookies

The current fixed-cell rule limits response amplification.[2]
The implementation must measure CPU cost, not only byte cost.

### Handshake cell exception

Handshake cells do not use the transport record state.
The first XX flight does not have an established transport cipher state.[20][31]

The specification must define the first-flight protection separately.
It must define the fields that are not yet AEAD-authenticated.
It must bind the complete handshake transcript into Noise.

Handshake cells must carry no application data before authentication.
A retry cookie must precede expensive state allocation.

### Record cipher profile blocker

The review currently defines security intent, not byte-compatible ciphertext.
The implementation must choose one record protection model.

The first model uses the standard Noise CipherState after the handshake.[31]
The second model uses Noise for authentication and one explicitly specified record AEAD layer.
The implementation must not combine both models without a versioned reason.

The selected record cipher profile must define:

- the exact Noise protocol name and handshake patterns
- the post-handshake protection model
- the directional key schedule for each epoch
- the nonce encoding
- the associated-data encoding
- the tag length
- the padding and length-field coverage
- the rekey derivation
- the state disposal rules

The recommended v1 direction is one explicit record cipher.
It must have a name that does not imply an unspecified Noise transport mode.
The record cipher profile remains a blocker until two implementations match a byte-for-byte record vector.

### First handshake-flight grammar blocker

The first XX flight is a state exception, not a complete wire format.
The v1 grammar must define an explicit handshake message code.
The receiver must select the Noise state from that code before it parses optional fields.

Before a session id exists, the context field must carry a handshake attempt identifier.
The nonce field must carry a handshake message number, not a transport nonce.
The grammar must define the IK and XX message order.
It must define the cookie request and response format.
It must define which fields are authenticated by the handshake transcript.
It must define padding coverage and maximum response size.
It must define duplicate and reordered handshake handling.

The handshake remains a blocker until two implementations match a byte-for-byte handshake vector.

### Cell format

Keep the v1 cell format as the baseline.
Version 1 has one cell profile.
Every v1 cell is exactly 1200 bytes.

| Field | Size | Rule |
| --- | ---: | --- |
| Version | 1 byte | Selects the full parameter set |
| Type | 1 byte | Handshake, transport, or relay |
| Reserved | 2 bytes | Zero on send, authenticate as header data |
| Context | 16 bytes | Session identifier or opaque relay token |
| Nonce | 8 bytes | Little-endian directional counter |
| Sealed payload | 1172 bytes | Noise-protected and padded |

The 1200-byte value describes the outer wire envelope.
It does not describe a nested relay cell.

Each envelope carries one protected record fragment.
A logical record may use one or more cells.
A relay envelope carries one record fragment and one relay context.
Both envelopes use the same total wire size.

The end-to-end record has its own variable logical length.
The implementation must define its maximum plaintext and ciphertext sizes.
The specification must include byte-for-byte direct and relayed examples.

### Path MTU policy

The implementation must validate the path before using 1200-byte UDP envelopes.
A constrained path can have a smaller effective MTU.[21][27]

Version 1 must fail clearly when path MTU is too small.
Smaller profiles require a new version and new byte vectors.
Authenticated path-MTU discovery can decide whether version 1 can run.
It must not silently select a different version 1 size.

Fragment logical records into cells.
Do not rely on IP fragmentation.
Test VPNs, tunnels, IPv4, IPv6, and reduced-MTU paths.

The outer type must not identify dummy traffic.
The sealed transport payload must identify dummy traffic.
An observer must not drop dummies by reading the type.[2]

The relay type remains visible.
The relay needs it to forward the cell.

The AEAD associated data must include every outer field.
This includes version, type, reserved bytes, context, and nonce.

### Datagram record processing

For each transport record, the receiver must perform these steps:

1. Parse the fixed outer envelope.
2. Select the directional key from the nonce epoch.
3. Check the nonce against the replay window.
4. Build canonical associated data from the outer header.
5. Verify and decrypt the sealed record.
6. Commit replay and epoch state after authentication.
7. Deliver the record to the application.

The receiver must not mutate state before authentication succeeds.
The receiver must not deliver a duplicate record.
Concurrent decryptions must use one serialized state commit.


### Relay reservation and forwarding

Use a relay reservation before data forwarding.
The reservation creates an opaque relay token.

The relay must bind the token to:

- the ingress connection
- the egress connection
- the session lease
- the expiry time
- the idle timeout

The relay must allocate a token only after admission control.
The admission record must include source limits and destination consent.
The relay must enforce quotas before forwarding data.

A relay must reject an expired or unknown token.
A relay must rate-limit invalid-token traffic.
A relay must not reflect traffic to an unallocated destination.

A relay may drop traffic at any time.
A relay must not receive plaintext payload data.

A relay token is not an anonymity mechanism.
The relay still sees connection endpoints, timing, and volume.

The relay design follows the end-to-end relay pattern in libp2p and DERP.[14][17]
The mesh protocol keeps its own fixed-cell and Noise rules.

### Direct-path upgrade

The client should start on the relay when necessary.
The client should attempt a direct UDP path in parallel.

Use a path challenge inside the authenticated session.
Bind the challenge to the session and candidate path.

Switch paths only after a valid response.
Treat the change as authenticated path migration.[28][29]
Keep the relay path until the switch succeeds.
Record the old path as a fallback until the new path proves liveness.

This design follows relay-assisted hole punching patterns.[15][16]
It also follows the practical relay-then-direct model used by DERP.[17]

### Data reliability

Use a reliable transport profile for ordered application data.
Use an unreliable profile only when the application requests it.

The reliable profile must use QUIC or equivalent transport behavior.[21][22]
UDP applications must respond to congestion on shared paths.[26]
The outer cryptographic nonce and inner transport packet number are separate counters.
It must define these behaviors:

1. Packet numbers and acknowledgement ranges.
2. RTT measurement and probe timeout.
3. Congestion control and pacing.
4. Flow control and receive credit.
5. Retransmission with fresh packet protection.
6. Duplicate application delivery prevention.
7. Per-peer memory and queue limits.
8. Fairness measurement on shared paths.


### Routing and future multi-hop

Version 1 should use direct paths and one relay hop.
It should not claim general multi-hop routing.

A future multi-hop version needs:

- authenticated neighbor sessions
- signed or authenticated route updates
- loop prevention
- route freshness
- route cost limits
- path diversity measurements
- route-eclipse tests

Babel supplies a useful routing reference.[10]
Yggdrasil also documents operational peer and routing behavior.[12]
Neither reference removes the need for a mesh-specific threat model.

### NAT traversal

Use an ICE-like candidate model for direct paths.[23]
Use more than one rendezvous source when available.
Use authenticated connectivity checks for every candidate.

Use a relay allocation when direct checks fail.[25]
Refresh consent while the path remains active.
Treat reachability results as path-specific and temporary.

A malicious rendezvous peer can lie about candidates.
The authenticated path check limits the result of that lie.
STUN-style observation does not guarantee direct connectivity.[24]



### Bootstrap and membership

Bootstrap data must be user-trusted.
The protocol must support more than one bootstrap bundle.

Each bundle must contain:

- signer identity
- sequence number
- issue time
- expiry time
- peer records
- optional relay records

The client must reject stale bundles.
The client must reject a lower sequence number.
The client must detect rollback to an older signer root.
The client must display the signer to the user.

Use more than one bootstrap source when available.
Do not let one bundle select every route.
Rotate the signer root through an authenticated continuity record.

Invite vouchers should contain an audience key.
They should contain an expiry and scope.
They should contain a depth or quota limit.

Voucher metadata must not be gossiped with route data.
The client should store voucher records encrypted at rest.

Invites can raise Sybil cost.
Invites cannot prove global Sybil resistance.

### Privacy and metadata

The protocol must separate these claims:

| Property | Baseline result |
| --- | --- |
| Payload confidentiality | Yes, under the crypto assumptions |
| Packet-length concealment | Yes, for the selected cell size |
| Relay payload privacy | Yes, for valid end-to-end sessions |
| Endpoint hiding from one relay | No |
| Timing concealment | No baseline guarantee |
| Global observer resistance | No baseline guarantee |
| Anonymity | No claim |
| Protocol camouflage | No TCP-only claim |

Tor research shows that low-latency routing does not remove timing correlation.[18]
Loopix research shows that stronger metadata protection needs cover and mixing.[19]

> **NOTE:** Fixed cells hide packet length only.
> They do not hide timing or total volume.

The mesh protocol should expose privacy settings.
It should expose the bandwidth and latency cost.

### Resource safety

The protocol must bound work before peer authentication.
It must bound memory for incomplete sessions.
It must bound relay queues per source.

The implementation must add these controls:

- handshake cookies
- token buckets
- queue limits
- connection limits
- idle timeouts
- relay lease expiry
- route advertisement limits
- log rate limits

A relay must not become an unbounded storage service.
A peer must not allocate memory from an unauthenticated length field.

## Threat-to-mechanism matrix

| Security property | Adversary | Mechanism | Claim | Status |
| --- | --- | --- | --- | --- |
| Payload confidentiality | A1-A4 | Noise and AEAD | Protected when endpoints hold valid keys | v1 |
| Peer authentication | A1-A3 | Noise identity keys | Protected after handshake authentication | v1 |
| Replay protection | A1, A3 | On-wire nonce and replay window | Replays outside the window fail | v1 |
| Header integrity | A1, A3 | Header as AEAD associated data | Header changes fail authentication | v1 |
| Packet length | A1-A3 | Fixed-size cells | Length leakage is reduced | v1 |
| Timing metadata | A1-A5 | None in baseline | Not protected | Explicit gap |
| Relay payload privacy | A3 | End-to-end sealed inner cell | Relay cannot decrypt valid payloads | v1 |
| Relay endpoint privacy | A3 | None in single-hop mode | Not protected | Explicit gap |
| NAT reachability | A1, A2 | Rendezvous, hole punching, relay | Best-effort reachability | v1 |
| UDP blocking | A2 | TCP ingress fallback | Ingress may work | v1 |
| HTTPS camouflage | A2 | None in TCP fallback | Not protected | Future |
| Route poisoning | A3, A4, A7 | Authenticated control plane | Protected only after routing design | Open |
| Sybil pressure | A4 | Invites, guards, path diversity | Cost increases, no guarantee | Partial |
| Bootstrap integrity | A7 | Signed, expiring bundles | Stale or altered bundles fail | v1 |
| Key theft | A6 | Rekey and re-handshake | Exposure is bounded, not removed | v1 |
| Endpoint compromise | A6 | None | Not protected | Non-goal |
| Resource exhaustion | A1, A3, A8 | Cookies, quotas, queue limits | Bounded work and memory | v1 |
| Global correlation | A5 | Optional cover profiles | No baseline guarantee | Future |

Every row has a mechanism or an explicit gap.
A row without either item is not a protocol promise.

## TDD acceptance tests

The implementation must use a RED-GREEN-REFACTOR cycle.

### RED

Write one failing test for one protocol behavior.
Run the test before writing the implementation.
Confirm that the test fails for the expected reason.

### GREEN

Write the smallest implementation that passes the test.
Run the focused test again.
Run the full protocol test suite after the focused test passes.

### REFACTOR

Remove duplication only after the tests pass.
Keep the protocol behavior unchanged.
Run the full suite after every refactor.

### Required protocol test vectors

| ID | Test | Expected result |
| --- | --- | --- |
| T01 | Fixed cell size | Every v1 cell has 1200 bytes |
| T02 | Header tamper | Any changed header fails AEAD |
| T03 | Duplicate nonce | The replay window rejects the duplicate |
| T04 | Old replay | An expired replay fails before decryption |
| T05 | Count-triggered epoch boundary | Sequence 0 follows the 2^16 boundary |
| T06 | Delayed old-epoch cell | The old replay window checks the cell first |
| T07 | Expired previous key | The old key and window are discarded together |
| T08 | Forged future epoch | State and active keys remain unchanged |
| T09 | Stale speculative key | The cached key is cleared on commit and reset |
| T10 | Cross-boundary burst loss | The first valid new-epoch cell recovers the direction |
| T11 | Multi-interval outage | The sender advances at most one timer epoch |
| T12 | Relay token privacy | Data cells contain no destination public-key prefix |
| T13 | Relay payload privacy | The relay cannot decrypt a valid payload |
| T14 | Direct path upgrade | The path switch keeps the same authenticated session |
| T15 | Handshake cookie | Invalid sources do not allocate unbounded state |
| T16 | Handshake amplification | The responder does not exceed the response bound |
| T17 | Selective acknowledgement | One lost cell does not stall later cells |
| T18 | Duplicate delivery | The application receives one copy only |
| T19 | Bootstrap freshness | Old or expired bundles are rejected |
| T20 | Voucher scope | An out-of-scope voucher is rejected |
| T21 | Key rotation | The successor key replaces the old key only after validation |
| T22 | Relay lease expiry | An expired token cannot forward data |
| T23 | Outer and inner byte budget | Direct and relayed envelopes match the declared sizes |
| T24 | First XX flight | Handshake protection matches the declared exception |
| T25 | Reordered concurrent decryptions | One serialized commit preserves replay state |
| T26 | Complete epoch loss | The receiver recovers or starts resynchronization |
| T27 | Multiple epoch gap | The receiver does not exceed its key-derivation work limit |
| T28 | Relay admission | Invalid sources cannot reflect or exhaust relay queues |
| T29 | NAT rebinding | The session validates a changed endpoint before switching |
| T30 | Relay disappearance | The session retries or fails over without nonce reuse |
| T31 | Process restart | The session restores or rejects state without replay |
| T32 | Route injection | An unauthenticated route update is rejected |
| T33 | Stale route state | An expired or replayed route update is rejected |
| T34 | Path MTU failure | V1 rejects a path without validated 1200-byte capacity |
| T35 | Identity-key compromise | Future sessions require rotation or revocation |
| T36 | Colluding relay trace | The privacy result matches the declared non-goal |
| T37 | Normative source check | No implementation starts while source documents conflict |
| T38 | Record cipher vector | Two implementations produce identical protected bytes |
| T39 | Handshake grammar vector | IK and XX messages parse and protect identically |



The existing wire format already lists seven epoch tests.[2]
This review adds path, bootstrap, reliability, and resource tests.

## Open decisions

The following decisions remain open.
They must not remain implicit.

### Exact reliability encoding

Select an acknowledgement range or bitmap layout.
Measure header cost and loss recovery.

### Relay reservation protocol

Define how both endpoints learn the opaque relay token.
Define token renewal and revocation.

### Privacy profile rates

Measure dummy traffic, burst smoothing, and battery cost.
Publish the cost with each profile.

### Maximum session age

Set a versioned maximum age for failed re-handshakes.
Test long relay outages and recovery.

### Guard policy

Define the minimum guard count for each deployment size.
Report shared operators and shared trust domains.

### Key backup and recovery

Define user recovery without silent key replacement.
Test device loss, rotation, revocation, and restore.

### Post-quantum transition

Select a future hybrid handshake only after review.
Use a new versioned parameter set.
Do not negotiate algorithms inside v1.

### Multi-hop routing

Do not add multi-hop data cells to v1.
Write a new threat model before adding them.

## Implementation order

Use one vertical slice at a time.

1. Define the outer envelope and inner record byte budgets.
2. Add direct and relayed byte-for-byte vectors.
3. Specify the first XX handshake flight.
4. Add the datagram record state machine.
5. Add nonce, replay-window, and epoch-gap behavior.
6. Add path-MTU validation and cell profiles.
7. Add handshake cookies and state limits.
8. Add the direct UDP session.
9. Add the QUIC-class reliable transport profile.
10. Add relay reservation tokens and admission controls.
11. Add relay forwarding and lease expiry.
12. Add direct-path upgrade and NAT recovery.
13. Add bootstrap and signed name records.
14. Add privacy profiles behind explicit configuration.
15. Add operational key rotation and recovery.

Write tests before each slice.
Run focused tests before the full suite.
Record all failures and their causes.

## Final assessment

The mesh design has a useful secure-overlay core.
Its strongest choices are small protocol scope, fixed cells, and end-to-end sealing.[1][2]

Its largest risks are metadata overclaiming, relay labeling, reliability, bootstrap trust, and resource abuse.

The recommended protocol does not claim anonymity.
It is a peer-authenticated encrypted overlay with optional relays.

That description is narrower.
It is also more defensible.

This review does not approve implementation.
Resolve the critical findings before interoperability work starts.

The next implementation should follow the decisions in this document.
It should not add features before the required tests pass.

## Sources

[1] https://raw.githubusercontent.com/codehubbers/mesh/main/THREAT_MODEL.md
[2] https://raw.githubusercontent.com/codehubbers/mesh/main/WIRE_FORMAT.md
[3] https://github.com/codehubbers/mesh/discussions/3
[4] https://github.com/codehubbers/mesh/discussions/4
[5] https://github.com/codehubbers/mesh/discussions/5
[6] https://github.com/codehubbers/mesh/pull/6
[7] https://www.asd-ste100.org/about_STE.html
[8] https://doi.org/10.5281/zenodo.23666006
[9] https://www.wireguard.com/protocol
[10] https://www.rfc-editor.org/rfc/rfc8966
[11] https://yggdrasil-network.github.io/about.html
[12] https://yggdrasil-network.github.io/faq.html
[13] https://github.com/cjdelisle/cjdns/blob/master/doc/Whitepaper.md
[14] https://github.com/libp2p/specs/blob/master/relay/circuit-v2.md
[15] https://github.com/libp2p/specs/blob/master/relay/DCUtR.md
[16] https://github.com/libp2p/specs/blob/master/autonat/README.md
[17] https://tailscale.com/docs/reference/derp-servers
[18] https://www.freehaven.net/anonbib/cache/tor-design.pdf
[19] https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-piotrowska.pdf
[20] https://noiseprotocol.org/noise_rev34.pdf
[21] https://www.rfc-editor.org/rfc/rfc9000
[22] https://www.rfc-editor.org/rfc/rfc9002
[23] https://www.rfc-editor.org/rfc/rfc8445
[24] https://www.rfc-editor.org/rfc/rfc8489
[25] https://www.rfc-editor.org/rfc/rfc8656
[26] https://www.rfc-editor.org/rfc/rfc8085
[27] https://www.rfc-editor.org/rfc/rfc8899
[28] https://ietf.org/ietf-ftp/rfc/rfc10069.html
[29] https://libp2p.io/docs/dcutr
[30] https://libp2p.io/docs/circuit-relay
[31] https://noiseprotocol.org/noise_rev34.html
[32] https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/piotrowska
