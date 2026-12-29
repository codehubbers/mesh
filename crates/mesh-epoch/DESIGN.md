# mesh-epoch design

> **Status: implements WIRE_FORMAT.md as merged, for review.** Not audited. Some of these rules are still [open questions](../../WIRE_FORMAT.md#open-questions), and the code will follow what the spec decides.

This crate implements the "Rekey and key epochs" section of [WIRE_FORMAT.md](../../WIRE_FORMAT.md). This document says what goes wrong on a real network without each rule, how the code prevents it, and which test shows that. Where it disagrees with WIRE_FORMAT.md, the spec is right.

## The bytes

A *nonce* is a number that must never be used twice with the same key. Here it is a counter, and it travels in the cell header:

```text
cell byte   20    21    22    23    24    25    26    27
          +-----+-----+-----+-----+-----+-----+-----+-----+
          | sequence  |              epoch                |   both little-endian
          |  16 bits  |             48 bits               |
          +-----+-----+-----+-----+-----+-----+-----+-----+

AEAD nonce = 00 00 00 00 | cell bytes 20 to 27
```

The *epoch* says which key sealed the cell, and the *sequence* counts cells under that key. They are one counter: after `(epoch 4, sequence 0xFFFF)` comes `(epoch 5, sequence 0)`.

The payload is sealed with an AEAD, a cipher that also produces a tag. If any bit of the cell changes, opening it fails.

```text
cell byte   0            28                                1184       1200
          +------------+---------------------------------+-----------+
          |   header   |  ciphertext (1156 bytes)        |    tag    |
          +------------+---------------------------------+-----------+
            readable     encrypted                         covers both
```

The 1156 plaintext bytes are opaque here. The layer that owns the inner framing reads them.

## What goes wrong, and what stops it

### Lost cells

Both sides change keys every 2^16 cells. If each side counted cells, the receiver would count fewer than were sent, because UDP loses some. It would stay on the old key, and every later cell would fail.

So the receiver does not count. It reads the epoch from the nonce, and the first cell to arrive from the new epoch says which key it needs.

### Forged epochs

Anyone can write a nonce. If the receiver changed keys when it *saw* a higher epoch, one forged packet would move it to a key the sender is not using.

So the receiver tries the next key on the side, and changes only if the tag verifies.

```mermaid
flowchart LR
    F["forged cell:<br/>epoch E + 1, garbage tag"] --> N1
    F --> S1
    subgraph naive ["Naive receiver"]
        N1["sees a higher epoch"] --> N2["switches to key E + 1"] --> N3["tag fails, but the<br/>switch already happened"] --> N4["real cells from epoch E<br/>no longer open"]
    end
    subgraph ours ["This crate"]
        S1["sees a higher epoch"] --> S2["tries key E + 1<br/>on the side"] --> S3["tag fails: drop"] --> S4["still in epoch E,<br/>real cells still open"]
    end
```

This is the whole path through `Receiver::open`, after the checks on cell type, session id and the reserved nonce:

```mermaid
flowchart TD
    A["cell arrives"] --> B{"which epoch does<br/>the nonce claim?"}
    B -->|"more than one ahead"| X1["drop: EpochJump"]
    B -->|"next"| C{"too many recent<br/>failures?"}
    C -->|"yes"| X2["drop: RateLimited"]
    C -->|"no"| D["derive the next key if<br/>not cached, then verify"]
    B -->|"current"| E{"seen before, or<br/>behind the window?"}
    B -->|"previous, inside grace"| E
    B -->|"anything older"| X3["drop: Replay"]
    E -->|"yes"| X3
    E -->|"no"| F["verify with that epoch's key"]
    D -->|"tag fails"| X4["drop: AuthFailed<br/>count one failure"]
    F -->|"tag fails"| X5["drop: AuthFailed"]
    D -->|"tag verifies"| G["commit: next becomes current,<br/>current becomes previous"]
    F -->|"tag verifies"| H["record the nonce"]
```

No cell changes the epoch, the active key or a replay window except below a "verify" box.

### Replayed cells

An attacker can record a sealed cell and send it again. The tag is genuine, so the AEAD accepts it.

So each epoch has a *replay window*, a bitmap of which of the last 2048 nonces were accepted. A nonce that is marked, or too old for the bitmap, is dropped before decryption. It is marked only after the tag verifies. Otherwise a forged cell could use up the nonce of a real one still in flight.

### Late cells

UDP reorders, so a cell sent just before a key change can arrive just after it. The receiver therefore keeps the previous key for 10 seconds. Two shortcuts would break this:

- **Keeping the key but not its replay window.** Every old cell the attacker recorded would be accepted once more.
- **Restarting the 10 seconds when an old cell arrives.** The attacker could send a few slowly and keep the old key alive, so it would still be there when the device is seized.

So the key and its window are one value with one deadline, set at the commit. From that moment the key opens nothing. It is wiped the next time the caller calls in, which is why an idle endpoint still has to call `Duplex::tick`.

### Outages

The sender also changes keys every 2 minutes. If it kept doing so through an outage, it would end up several epochs ahead. The receiver accepts only one epoch forward, so it would drop everything once the network came back.

So the timer fires only if a cell from the peer has authenticated in the current epoch. Only the receiving half knows that. If a caller forgot to pass it on, the timer would never fire and nothing would look broken, so `Duplex` owns both halves and passes it on itself.

### Reused nonces

Two cells sealed under the same key and nonce leak the XOR of their plaintexts and let an attacker forge tags. The risky moment is the last cell of an epoch, where sealing and rekeying happen together. If the rekey failed after the cell was sealed, the counter would still point at a spent nonce.

So `Sender::seal` does everything that can fail before it spends the nonce. If it returns an error, no nonce was used.

## Traceability

| Attack or Network Fault | What Breaks Without Defense | Enforced Invariant | Exact Rust Symbol (file:item) | Deterministic Test (test_fn) |
| --- | --- | --- | --- | --- |
| Cells lost across a key change | Receiver stays on the old key | The first genuine cell of the next epoch moves it | `src/receiver.rs:Receiver::open_next` | `vector_6_cross_boundary_burst_loss` |
| Forged cell, one epoch ahead | Receiver moves to a key nobody uses | No commit without a valid tag. At most 4 failed checks per window, one derivation | `src/receiver.rs:Receiver::open_next` | `vector_4_forged_future_epoch`, `forged_next_epoch_flood_is_bounded` |
| Forged cell, further ahead | Unbounded key derivation | Dropped before the cipher | `src/receiver.rs:Receiver::open` | `vector_4_forged_future_epoch` |
| Replay in the current epoch | Data delivered twice | Dropped before decryption | `src/replay.rs:ReplayWindow::check` | `replay_window_edge`, `ring_matches_a_set_model` |
| Replay of an old-epoch cell | Delivered again after the key change | The old window is kept, checked and updated | `src/receiver.rs:Epoch::open` | `vector_2_delayed_in_window_cell` |
| Old cells sent to keep the old key alive | Old key is never erased | The deadline is set once, at the commit | `src/receiver.rs:Receiver::tick` | `vector_3_expired_grace_cap` |
| Forged cell with a future sequence number | A genuine cell's nonce is used up | Nonces are marked only after authentication | `src/replay.rs:ReplayWindow::mark` | `a_failed_check_does_not_use_up_the_nonce` |
| Bits changed in transit | Altered header or data accepted | The tag covers the header and the ciphertext | `src/cipher.rs:ChaChaPoly` | `bit_flips_against_the_real_cipher` |
| Outage longer than 2 minutes | Timer moves the sender out of reach | At most one timer rekey without hearing the peer | `src/sender.rs:Sender::tick` | `vector_7_multi_interval_outage_recovery` |
| Message sealed under nonce 2^64 - 1 | The next key could appear on the wire | The cipher refuses that nonce for messages | `src/cipher.rs:ChaChaPoly::message_nonce` | `the_cipher_refuses_messages_under_the_reserved_nonce` |
| Error during the last seal of an epoch | Nonce reused | Fallible steps come first | `src/sender.rs:Sender::seal` | `a_failed_rekey_seals_nothing` |
| Both directions given one key | Every nonce used twice | Refused at construction | `src/duplex.rs:Duplex::new` | `duplex_refuses_one_key_for_both_directions` |
| Clock steps backwards | Expired key comes back | Earlier readings count as the latest one | `src/receiver.rs:Receiver::tick` | `a_clock_that_steps_back_revives_nothing` |
| Keys or plaintext in logs | Secrets leave the process | `Debug` prints `<redacted>` | `src/key.rs:TransportKey`, `src/receiver.rs:Opened` | `debug_output_contains_no_secrets` |

`chaos_matches_the_oracle_at_every_step` exercises the loss, forgery, replay, grace, timer and clock rows together. A separate model predicts the verdict for every cell that parses, so a receiver that wrongly drops good cells fails too. It uses a fast stand-in cipher, and `chaos_with_the_real_cipher` is a shorter run with ChaCha20-Poly1305.

## Known gaps

The spec has these today, and the crate follows it as written. A `known_gap` test shows each one.

**A sender can get two epochs ahead.** The receiver accepts only one epoch forward, so it drops everything in that direction. It recovers if a late cell from the skipped epoch arrives. If none does, or none was ever sent, the direction stays down until the next re-handshake. The tests show five ways to get there:

- A whole epoch of cells is lost. The count trigger does not wait for the peer.
- An outage ends with the peer's cell arriving before ours.
- Only one direction loses cells.
- **One side only receives for two rekey intervals.** Nothing has to be lost. Every cell it receives proves the peer is alive, so its timer fires at 2 and 4 minutes. Its first cell after that is in epoch 2, and the peer is still waiting in epoch 0.
- A forger blocks the epoch change. The session id is readable, so anyone on the path can send forged next-epoch cells. Four at the start of each one-second window use up the rate limit, and genuine next-epoch cells are dropped with the rest. If that lasts until the sender's next rekey, the direction stays down even after the forger stops.

The [epoch model](../../model/FINDINGS.md) found the first three and the last, as F1 to F4. WIRE_FORMAT.md lists all five under its open questions, with candidate fixes.

## Where the spec is silent

These are choices, not settled rules. Where the [conformance vectors](../../vectors/README.md) declare a value, this crate uses the same one.

| Question | Choice here |
| --- | --- |
| How large is the replay window? | 2048 nonces, one window per epoch |
| When does the grace cap run? | From the receiver's commit. At exactly 10 seconds the key no longer opens anything |
| How many old epochs are kept? | One. A second commit inside 10 seconds drops the older key early |
| Is a late cell recorded in the old window? | Yes. Otherwise it could be replayed until the cap |
| What is the rate limit? | 4 failures per one-second window, counted from the first failure |
| When is the rekey timer due? | At exactly 2 minutes. A held jump runs as soon as a peer cell authenticates |
| Does a count rekey restart the timer and clear liveness? | Yes, entering any epoch does |
| Does finishing the handshake count as hearing the peer? | No. In every epoch, epoch 0 included, only a cell that authenticates counts |
| How does the 8-byte nonce fill the AEAD's 12 bytes? | As in Noise: four zero bytes, then the 8 bytes as they are on the wire |
| What does `Rekey()` compute? | Noise's default: encrypt 32 zero bytes under nonce 2^64 - 1 and keep the first 32 bytes. THREAT_MODEL.md calls it "a one-way hash", which could be read as BLAKE2s and would give different keys |
| What happens at the end of the nonce space? | Noise reserves 2^64 - 1, so the sender refuses to seal after 2^64 - 2. In the last epoch a due timer also ends the direction |

## Why it is built this way

**One type for an epoch.** With `prev_key` and `prev_window` as two separate options, two of the four combinations are bugs. Here a key and its window are one `Epoch`, and previous, current and next all open cells through the same function. The bitmap is a fixed 256 bytes, so a peer cannot make it grow.

**One public type.** A caller gets `Duplex` with the parameters of wire version 1, and nothing to configure. Starting in the middle of a session, changing the timers or swapping the cipher would each be a way to reuse a nonce or leave the wire version, so only the crate's own tests can do them. That is why those tests live in `src/tests`.

**What wiping memory promises.** Keys, replay windows and plaintext buffers are overwritten when dropped. Session ids, counters and times are only dropped, since the first two are readable on the wire anyway. Copies of secrets can survive: Rust may have moved a value and left its bytes behind, and the cipher crates do not wipe all of their own working memory. No test here can check this.

**What is left out.** Handshakes, inner framing, acknowledgements and sockets. The caller owns the clock and the hourly re-handshake: it builds a new `Duplex` from the new keys and drops the old one, which is what wipes the old session.

## Checking it

```sh
cargo test -p mesh-epoch
```

The expected bytes in `src/tests/known_answers.rs` come from Python's `cryptography` package, and [`known_answers.py`](src/tests/known_answers.py) next to it prints them again. That checks the cipher calls and the byte layout. It does not check the reading of the spec, because the script and the crate share an author.

---

This document is licensed under [CC BY 4.0](../../LICENSE.docs).
