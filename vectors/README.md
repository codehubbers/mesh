# Conformance test vectors

Language-neutral test vectors for [WIRE_FORMAT.md](../WIRE_FORMAT.md). They are JSON data files with a JSON Schema each, in the style of [Wycheproof](https://github.com/C2SP/wycheproof). An implementation in any language can prove conformance by loading the files and checking every vector. It does not need to read the Rust code.

| File | Covers | Schema |
| --- | --- | --- |
| [`cells.json`](cells.json) | The fixed-size cell codec: layout, byte order, type values, reserved bytes, length, version and type rejection | [`schema/cells.schema.json`](schema/cells.schema.json) |
| [`rekey.json`](rekey.json) | Rekey and key epochs as a state machine, including the 7 required test vectors | [`schema/rekey.schema.json`](schema/rekey.schema.json) |

## Conventions shared by both files

- Byte strings are lowercase hex.
- A nonce is a string: `0x` plus 16 lowercase hex digits, for example `"0x0000000000040001"`. This is the integer value in big-endian notation, so epoch and sequence can be read off directly (here epoch 4, sequence 1). The string form is used because a 64-bit value does not fit a JSON number safely. On the wire the nonce is little-endian; `cells.json` shows those bytes.
- Every vector has an `id`, a `comment`, and a `spec_ref`. `spec_ref` lists the WIRE_FORMAT.md requirement IDs the vector checks, comma-separated, for example `"WIRE-112, WIRE-114"`. Until PR [#35](https://github.com/codehubbers/mesh/pull/35) lands the `[WIRE-NNN]` tags in `WIRE_FORMAT.md`, these IDs are provisional placeholders.
- `flags` name the declared choices a vector's outcome depends on. Each flag is explained in the file's `notes`.
- `parameters` in each file header declares every value or behavior that the spec leaves open. The vectors are correct relative to these choices. See [Spec gaps](#spec-gaps).

## `cells.json`

Each test has `kind` `parse` or `build`.

- **parse**: decode `input_hex`.
  - If `result` is `valid`, the input must parse to the fields in `parsed` (`version`, `cell_type`, `reserved_hex`, `routing_context_hex`, `nonce`, `payload_hex`). Serializing the parsed cell again must give back the exact input bytes, reserved bytes included.
  - If `result` is `invalid`, the input must be rejected with the error in `error`.
- **build**: construct a cell from `build` (version, type, routing context, nonce, payload). Reserved bytes are not an input: they must be emitted as zero.
  - If `result` is `valid`, the output bytes must equal `output_hex`.
  - If `result` is `invalid`, the builder must refuse with `error`.

Error kinds:

| `kind` | Extra fields | Meaning |
| --- | --- | --- |
| `invalid_length` | `expected_length` (1200), `actual_length` | Input is not exactly 1200 bytes |
| `unknown_version` | `value` | Version byte is not 1 |
| `unknown_cell_type` | `value` | Type byte is not 0, 1 or 2 |

`result` is always mandatory. For vectors flagged `ErrorPrecedence`, the input has more than one fault. An implementation that checks in a different order from `parameters.error_precedence` can report another error kind.

## `rekey.json`

These vectors model one direction of a session at the state-machine level. There is no crypto implementation yet, so the crypto is abstracted away:

- `auth_ok` is an input. It says whether the cell would authenticate under the key for its epoch, if the receiver tried.
- `aead_key` is an output. It says which key the receiver's single AEAD check used: `current`, `prev` or `next`. `none` means the cell was rejected before decryption.

With these two fields, "checked before decryption", "fails closed even if it would otherwise have decrypted" and "at most one AEAD check" can all be observed.

`epoch = nonce >> 16` and `sequence = nonce & 0xffff`, exactly as the spec says. Time is `t_ms`, a monotonic clock in milliseconds. Each test has `role` `sender` or `receiver`. `required_case` gives the number of the WIRE_FORMAT.md "Required test vectors" item it covers, or `null` for an extra vector. Cases 1 and 7 each have a sender vector and a receiver vector with matching nonces.

### Receiver vectors

`initial_state` is `{current_epoch}`. It means the receiver holds the active key for that epoch, with an empty replay window, no `prev_key`, no cached `next_key` and zero failures.

| Event | Fields | Expected |
| --- | --- | --- |
| `cell` | `t_ms`, `nonce`, `auth_ok` | `verdict`, `aead_key`, `state` |
| `tick` | `t_ms` | `state` (time passes, nothing arrives) |
| `rehandshake` | `t_ms` | `state` (full re-handshake completes) |

Verdicts: `accept`, `drop_replay`, `drop_epoch_jump`, `drop_auth_fail`, `drop_rate_limited`. A cell from an epoch whose grace cap has expired gets `drop_replay`, because the spec says it "fails closed as a replay".

`state` after each event:

| Field | Meaning |
| --- | --- |
| `current_epoch` | Active epoch |
| `highest_nonce` | Highest nonce accepted in the active replay window, or `null` |
| `prev_epoch` | Epoch whose `prev_key` and replay window are retained, or `null` |
| `prev_expires_at_ms` | When they are discarded, or `null` |
| `next_key_epoch` | Epoch of the cached speculative `next_key`, or `null` |
| `next_key_failures` | Failed checks against `next_key` in the current rate-limit window |

### Sender vectors

`initial_state` and `state` are `{current_epoch, next_seq, epoch_started_at_ms, peer_live}`. `peer_live` means a peer cell has authenticated since the sender entered `current_epoch`.

| Event | Meaning |
| --- | --- |
| `send` | Send one cell. Expect `emitted_nonce` |
| `tick` | Time passes. The rekey timer may fire |
| `peer_authenticated` | A cell from the peer authenticated in the opposite direction |

Every event expects `rekeyed` (whether `Rekey()` ran during the event), `timer_held` (whether, after the event, the timer is due but held for lack of peer liveness) and `state`.

## Using the vectors in another implementation

1. Optionally, validate each file against its schema with any JSON Schema draft 2020-12 validator.
2. For `cells.json`, run every `parse` vector through your decoder and every `build` vector through your encoder. Compare the results with the expectations above.
3. For `rekey.json`, expose a test hook. The hook must create a receiver at a given epoch, or a sender in a given state. It must also feed events with an injected clock and an injected authentication result in place of real AEAD.
4. Replay each test's events in order. After every event, compare the verdict, `aead_key` or emitted nonce, and the state projection.
5. If your implementation makes a different choice for a declared parameter, vectors flagged with that parameter may legitimately differ. Report the parameter instead of skipping the vector silently.

## Running the Rust check

```sh
cargo test -p mesh-conformance
```

The test-only crate [`crates/mesh-conformance`](../crates/mesh-conformance) checks both files:

- `tests/cells.rs` runs `cells.json` against the real `mesh-wire` codec.
- `tests/rekey.rs` runs `rekey.json` against a small reference epoch state machine defined in the test. That machine is pure and deterministic, and each of its branches quotes the spec rule it implements. It exists only to show that the vectors agree with the spec text. It is not a protocol implementation. The expected values in `rekey.json` were written by hand from the spec, not generated by the machine.

Both checks also assert the following:

- ids are unique.
- Every flag has a note.
- Every `spec_ref` is well-formed.
- All 7 required rekey cases are present.
- The file's declared parameters are the choices the reference implements.

Once WIRE_FORMAT.md carries `[WIRE-NNN]` tags, the checks also require every referenced ID to exist there.

## Spec gaps

The spec does not fix the following choices. The vector files declare each one in `parameters`, and this README lists them so they can be settled in the spec.

**Cell codec (`cells.json`)**

1. **Error precedence.** No check order is specified for an input with several faults. Declared: `invalid_length`, then `unknown_version`, then `unknown_cell_type`, which is what `mesh-wire` does.

**Rekey (`rekey.json`)**

2. **Replay window size and shape.** `replay_window = 2048` nonces. There is one window per epoch (the spec keeps the old epoch's window separately). A nonce `n` is outside the window when `highest - n >= 2048`. A failed AEAD check never marks the window.
3. **Grace clock start.** The grace cap counts from the receiver's commit of the new epoch (`receiver_commit`).
4. **Grace boundary instant.** `prev_key` is gone at `t_ms >= commit + 10000` (`expired_at_deadline`). A cell at exactly the deadline is a replay.
5. **Number of retained previous epochs.** One (`retained_prev_epochs = 1`). A second transition inside the grace cap discards the older prev epoch at once.
6. **When `next_key` is derived.** Lazily, on the first cell that claims `current_epoch + 1` (`next_key_derivation = "lazy"`). The key stays cached after a failed check and is cleared on commit or re-handshake. An eager implementation would show a different `next_key_epoch`, but the same verdicts.
7. **Rate limit on failed `next_key` checks.** At most `next_key_fail_limit = 4` failures per `next_key_fail_window_ms = 1000`. The window is fixed: it opens at the first failure and resets once 1000 ms have passed, or on commit or re-handshake. While the limit is reached, `current_epoch + 1` cells get `drop_rate_limited` before decryption, genuine ones included. Checks against the current and previous keys are not rate-limited.
8. **Receiver check order.** First the epoch is classified (more than `+1` ahead gives `drop_epoch_jump`). Then come the replay window (current or prev epoch) or the rate limit (next epoch), then the single AEAD check. Grace expiry is evaluated at the start of every event.
9. **Timer boundary.** The rekey timer is due when `t_ms - epoch_started_at_ms >= 120000` (`due_at_interval`).
10. **Timer and liveness scope.** The timer and the `peer_live` flag restart at every epoch entry, whether count-triggered or timer-triggered (`every_epoch_entry`). Liveness observed before entering the epoch does not count.
11. **When a held timer jump runs.** On the `peer_authenticated` event that restores liveness (`on_peer_authenticated`), not at the next send or tick.
12. **Liveness right after a handshake.** The spec does not say whether completing the handshake counts as peer liveness for epoch 0. The vectors avoid the question by giving `peer_live` explicitly in `initial_state`.
13. **Nonce exhaustion.** Nothing says what happens after epoch `2^48 - 1`, sequence `0xFFFF`. There is no vector for it.

## Spec issues found while writing the vectors

Several of these overlap with the Quint model findings in [`model/FINDINGS.md`](../model/FINDINGS.md) ([#33](https://github.com/codehubbers/mesh/pull/33)) and the follow-up spec and implementation PRs ([#32](https://github.com/codehubbers/mesh/pull/32), [#40](https://github.com/codehubbers/mesh/pull/40), [#41](https://github.com/codehubbers/mesh/pull/41)).

- **The count trigger can break the `+1` receiver cap (`F1` in [`model/FINDINGS.md`](../model/FINDINGS.md)).** The message-count trigger has no liveness hold. Suppose more than 2^16 consecutive cells are lost, or a timer advance is followed by 2^16 sends during an outage. The receiver is then 2 or more epochs behind and drops every cell as `drop_epoch_jump` until the hourly re-handshake. Required case 6 therefore holds only for a burst that crosses a single boundary. Tracked as an open question in [WIRE_FORMAT.md](../WIRE_FORMAT.md#open-questions) ([#32](https://github.com/codehubbers/mesh/pull/32)); [#41](https://github.com/codehubbers/mesh/pull/41) proposes gating both triggers on an epoch ACK.
- **The liveness hold does not keep timer drift at `+1` either (`F2`–`F3` in [`model/FINDINGS.md`](../model/FINDINGS.md)).** The hold measures the reverse direction: a peer cell that authenticates proves the peer is alive, not that the peer has received any cell of the sender's current epoch. Three consequences follow.
  - In case 7, suppose liveness returns before any `E + 1` cell reaches the receiver: a reverse cell arrives first, or the first forward cells after the outage are lost. The sender then releases its held jump to `E + 2`, and the receiver, still at `E`, drops `(E + 2) << 16` as `drop_epoch_jump` until the hourly re-handshake. `tx-outage-liveness-hold` and `rx-outage-recovery` pass only because `0x80003` is delivered before the `peer_authenticated` event at t=421000. Releasing the jump at the next send instead fails the same way.
  - With asymmetric loss, where every forward cell is lost but reverse cells keep arriving, `peer_live` becomes true again in every epoch. The sender then advances once per interval, with no bound.
  - With no loss at all, a side that receives but does not send for two timer intervals keeps passing the hold. It advances twice without sending a cell, so its first cell afterwards is two epochs ahead and is dropped as `drop_epoch_jump`.

  The spec's claim that the hold "bounds timer-driven drift to at most `+1` epoch regardless of outage duration while keeping the `+1` receiver cap intact" therefore holds only for a symmetric outage, and only when an `E + 1` cell is delivered before liveness returns. Also tracked in [WIRE_FORMAT.md](../WIRE_FORMAT.md#open-questions) ([#32](https://github.com/codehubbers/mesh/pull/32)) and [#41](https://github.com/codehubbers/mesh/pull/41).
- **"Lockstep" in THREAT_MODEL.md (`F9` in [`model/FINDINGS.md`](../model/FINDINGS.md)).** At the time these vectors were written, THREAT_MODEL.md said "Rekey has to happen in lockstep. Both sides must rekey at the same point." WIRE_FORMAT.md, by contrast, makes rekey per-direction and wire-driven, so that receiver-side lockstep is not needed; [#32](https://github.com/codehubbers/mesh/pull/32) updated [THREAT_MODEL.md](../THREAT_MODEL.md) to match.
- **The rate limit is also a denial-of-service lever (`F4` in [`model/FINDINGS.md`](../model/FINDINGS.md)).** An attacker who can inject cells can use up the `next_key` failure budget and delay a genuine epoch transition for one window (shown by `rx-next-key-rate-limit`). Tracked as an open question in [WIRE_FORMAT.md](../WIRE_FORMAT.md#open-questions) ([#32](https://github.com/codehubbers/mesh/pull/32)); [#40](https://github.com/codehubbers/mesh/pull/40) proposes removing the failure limit and caching `next_key` once per epoch.
- **Required case 1 says "sending 2^16 messages".** The vectors start the sender at sequence `0xFFFE` instead of emitting 65536 events. This exercises the same boundary.
- **Required case 5 says stale keys are "never reused".** With crypto abstracted, key identity is not modeled. The vectors show that the cache is empty (`next_key_epoch` is `null`) after a commit and after a re-handshake, and that a cell for the old session's epoch is never checked against a cached key.

## License

The conformance vector JSON files and JSON Schemas in this directory are licensed under the [Apache License 2.0](../LICENSE), matching the code workspace so external implementations can reuse them directly. This documentation (`vectors/README.md`) is licensed under [CC BY 4.0](../LICENSE.docs).

## Author

d3vn0mi

### Running the implementation checks

Run `cargo test -p mesh-epoch production_rekey_vectors` for the production
sender and receiver, or `cargo test --workspace` for both the implementation
and the independent reference model. They share the vector format. Only the
unit tests can initialize a production machine in the middle of an epoch.
