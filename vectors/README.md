# Conformance test vectors

Language-neutral test vectors for [WIRE_FORMAT.md](../WIRE_FORMAT.md). They are JSON data files with a JSON Schema each, in the style of [Wycheproof](https://github.com/C2SP/wycheproof). An implementation in any language can prove conformance by loading the files and checking every vector. It does not need to read the Rust code.

| File | Covers | Schema |
| --- | --- | --- |
| [`cells.json`](cells.json) | The fixed-size cell codec: layout, byte order, type values, reserved bytes, length, version and type rejection | [`schema/cells.schema.json`](schema/cells.schema.json) |
| [`rekey.json`](rekey.json) | Rekey and key epochs as a state machine, including the 12 required test vectors | [`schema/rekey.schema.json`](schema/rekey.schema.json) |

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

These vectors model one direction of a session at the state-machine level, with the crypto abstracted away:

- `auth_ok` is an input. It says whether the cell would authenticate under the key for its epoch, if the receiver tried.
- `aead_key` is an output. It says which key the receiver's single AEAD check used: `current`, `prev` or `next`. `none` means the cell was rejected before decryption.

With these two fields, "checked before decryption", "fails closed even if it would otherwise have decrypted" and "at most one AEAD check" can all be observed.

`epoch = nonce >> 16` and `sequence = nonce & 0xffff`, exactly as the spec says. Time is `t_ms`, a monotonic clock in milliseconds. Each test has `role` `sender` or `receiver`. `required_case` gives the number of the WIRE_FORMAT.md "Required test vectors" item it covers, or `null` for an extra vector. Cases 1 and 7 each have a sender vector and a receiver vector with matching nonces.

### Receiver vectors

`initial_state` is `{current_epoch}`. It means the receiver holds the active key for that epoch, with an empty replay window, no `prev_key` and no cached `next_key`.

| Event | Fields | Expected |
| --- | --- | --- |
| `cell` | `t_ms`, `nonce`, `auth_ok` | `verdict`, `aead_key`, `state` |
| `tick` | `t_ms` | `state` (time passes, nothing arrives) |
| `rehandshake` | `t_ms` | `state` (full re-handshake completes) |

Verdicts: `accept`, `drop_replay`, `drop_epoch_jump`, `drop_auth_fail`. A cell from an epoch whose grace cap has expired gets `drop_replay`, because the spec says it "fails closed as a replay".

`state` after each event:

| Field | Meaning |
| --- | --- |
| `current_epoch` | Active epoch |
| `highest_nonce` | Highest nonce accepted in the active replay window, or `null` |
| `prev_epoch` | Epoch whose `prev_key` and replay window are retained, or `null` |
| `prev_expires_at_ms` | When they are discarded, or `null` |
| `next_key_epoch` | Epoch of the cached speculative `next_key`, or `null` |

### Sender vectors

`initial_state` and `state` contain `current_epoch`, `next_seq`, `epoch_started_at_ms` and `epoch_acked`. The last flag records that the peer confirmed the current epoch of this direction. An initial `next_seq` above 0 means that many cells of the epoch were already sent, so an `epoch_ack` for it counts at once.

| Event | Meaning |
| --- | --- |
| `send` | Send one cell. Expect `emitted_nonce` |
| `tick` | Time passes. The rekey timer may fire |
| `epoch_ack` | An authenticated cell from the peer confirms `epoch` for this sending direction |

Each event expects `rekeyed`, `timer_held` and the post-event `state`. A successful send also expects `emitted_nonce`. At the count boundary of an unacknowledged epoch the sender emits nothing and `next_seq` becomes `null`. From then on every event expects `rehandshake_required: true` and changes nothing, including a late `epoch_ack`. The field is absent everywhere else. How an implementation reports this is up to it; `mesh-epoch` returns an error.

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
- All 12 required rekey cases are present.
- The file's declared parameters are the choices the reference implements.

Once WIRE_FORMAT.md carries `[WIRE-NNN]` tags, the checks also require every referenced ID to exist there.

## Running the implementation checks

Run `cargo test -p mesh-epoch production_rekey_vectors` for the production
sender and receiver, or `cargo test --workspace` for both the implementation
and the independent reference model. They share the vector format. Only the
unit tests can initialize a production machine in the middle of an epoch.

## Spec gaps

The spec does not fix the following choices, except for 6 and 7, which it now settles the same way. The vector files declare each one in `parameters`, and this README lists them so they can be settled in the spec.

**Cell codec (`cells.json`)**

1. **Error precedence.** No check order is specified for an input with several faults. Declared: `invalid_length`, then `unknown_version`, then `unknown_cell_type`, which is what `mesh-wire` does.

**Rekey (`rekey.json`)**

2. **Replay window size and shape.** `replay_window = 2048` nonces. There is one window per epoch (the spec keeps the old epoch's window separately). A nonce `n` is outside the window when `highest - n >= 2048`. A failed AEAD check never marks the window.
3. **Grace clock start.** The grace cap counts from the receiver's commit of the new epoch (`receiver_commit`).
4. **Grace boundary instant.** `prev_key` is gone at `t_ms >= commit + 10000` (`expired_at_deadline`). A cell at exactly the deadline is a replay.
5. **Number of retained previous epochs.** One (`retained_prev_epochs = 1`). A second transition inside the grace cap discards the older prev epoch at once.
6. **When `next_key` is derived.** Lazily, on the first cell that claims `current_epoch + 1` (`next_key_derivation = "lazy"`). The key stays cached after a failed check and is cleared on commit or re-handshake. An eager implementation would show a different `next_key_epoch`, but the same verdicts.
7. **Repeated failed checks.** The cached key stays available: every cell that claims `current_epoch + 1` gets its own check, whatever earlier checks returned. See `rx-next-key-cache`.
8. **Receiver check order.** First the epoch is classified (more than `+1` ahead gives `drop_epoch_jump`). Then comes the replay window (current or prev epoch), then the single AEAD check. Grace expiry is evaluated at the start of every event.
9. **Timer boundary.** The rekey timer is due when `t_ms - epoch_started_at_ms >= 120000` (`due_at_interval`).
10. **Held timer release.** A held timer jump runs on the matching `epoch_ack` itself, not on the next `tick` or `send` (`on_epoch_ack`).
11. **Nonce exhaustion.** Nothing says what happens after epoch `2^48 - 1`, sequence `0xFFFF`. There is no vector for it.

## Spec issues found while writing the vectors

- **"Lockstep" in THREAT_MODEL.md (`F9` in [`model/FINDINGS.md`](../model/FINDINGS.md)).** At the time these vectors were written, THREAT_MODEL.md said "Rekey has to happen in lockstep. Both sides must rekey at the same point." WIRE_FORMAT.md, by contrast, makes rekey per-direction and wire-driven, so that receiver-side lockstep is not needed; [#32](https://github.com/codehubbers/mesh/pull/32) updated [THREAT_MODEL.md](../THREAT_MODEL.md) to match.
- **Required case 1 says "sending 2^16 messages".** The vectors start the sender at sequence `0xFFFE` instead of emitting 65536 events. This exercises the same boundary.
- **Required case 5 says stale keys are "never reused".** With crypto abstracted, key identity is not modeled. The vectors show that the cache is empty (`next_key_epoch` is `null`) after a commit and after a re-handshake, and that a cell for the old session's epoch is never checked against a cached key.

## License

The conformance vector JSON files and JSON Schemas in this directory are licensed under the [Apache License 2.0](../LICENSE), matching the code workspace so external implementations can reuse them directly. This documentation (`vectors/README.md`) is licensed under [CC BY 4.0](../LICENSE.docs).

## Author

d3vn0mi
