from pathlib import Path
import re

import pytest

DOC = Path(__file__).resolve().parents[1] / "docs" / "mesh-protocol-review-ste100.md"


def read_doc() -> str:
    if not DOC.exists():
        pytest.fail(f"document does not exist: {DOC}")
    return DOC.read_text(encoding="utf-8")


def prose_lines(text: str):
    in_code = False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            in_code = not in_code
            continue
        if in_code or not line.strip():
            continue
        if line.lstrip().startswith("|") or line.lstrip().startswith(">"):
            continue
        yield line.strip()


def word_count(sentence: str) -> int:
    sentence = re.sub(r"https?://\S+", "URL", sentence)
    sentence = re.sub(r"\[[0-9]+\]", "", sentence)
    return len(re.findall(r"\b[\w][\w'/-]*\b", sentence))


def test_review_document_exists():
    assert DOC.exists()
    assert DOC.stat().st_size > 10_000


def test_document_has_required_protocol_sections():
    text = read_doc()
    required = [
        "## Purpose and scope",
        "## Security objectives",
        "## Adversaries and assumptions",
        "## Design debate",
        "## Recommended protocol direction",
        "## Threat-to-mechanism matrix",
        "## TDD acceptance tests",
        "## Open decisions",
        "## Sources",
    ]
    missing = [heading for heading in required if heading not in text]
    assert not missing, f"missing headings: {missing}"


def test_document_makes_decisions_for_known_open_questions():
    text = read_doc().lower()
    decisions = [
        "data reliability",
        "relay hint",
        "transport",
        "bootstrap",
        "sticky guard",
        "key backup",
        "post-quantum",
        "cover traffic",
    ]
    missing = [item for item in decisions if item not in text]
    assert not missing, f"missing decision topics: {missing}"


def test_document_distinguishes_guarantees_from_non_goals():
    text = read_doc().lower()
    assert "does not provide anonymity" in text or "does not claim anonymity" in text
    assert "global passive" in text
    assert "sybil" in text
    assert "single-hop" in text
    assert "relay sees" in text


def test_document_uses_inline_numbered_citations_and_sources_block():
    text = read_doc()
    cited = {int(n) for n in re.findall(r"\[([0-9]+)\]", text)}
    assert len(cited) >= 10, f"expected at least 10 inline citations, found {sorted(cited)}"
    sources_start = text.index("## Sources")
    sources = text[sources_start:]
    listed = {int(n) for n in re.findall(r"^\[([0-9]+)\](?::)?\s+", sources, flags=re.MULTILINE)}
    assert cited <= listed, f"citations without source entries: {sorted(cited - listed)}"


def test_normative_sentences_are_short():
    text = read_doc()
    violations = []
    for line in prose_lines(text):
        if not re.search(r"\b(MUST|MUST NOT|SHOULD|SHOULD NOT|RECOMMENDED|NOT RECOMMENDED)\b", line):
            continue
        for sentence in re.split(r"(?<=[.!?])\s+", line):
            if word_count(sentence) > 20:
                violations.append((word_count(sentence), sentence))
    assert not violations, "normative sentences exceed 20 words: " + repr(violations[:5])


def test_tdd_section_has_failure_oracle_and_test_vectors():
    text = read_doc().lower()
    for phrase in [
        "red",
        "green",
        "failing test",
        "count-triggered epoch boundary",
        "forged future epoch",
        "multi-interval outage",
    ]:
        assert phrase in text, f"missing TDD or protocol test phrase: {phrase}"


def test_document_calls_out_blocking_protocol_defects():
    text = read_doc().lower()
    for phrase in [
        "valid byte budget",
        "first xx flight",
        "complete epoch loss",
        "quic or equivalent",
        "ice-like candidate model",
    ]:
        assert phrase in text, f"missing blocking review issue: {phrase}"


def test_document_has_layer_state_machines_and_extended_vectors():
    text = read_doc().lower()
    assert "one state machine per layer" in text
    assert "| t31 | process restart |" in text
    assert "| t36 | colluding relay trace |" in text


def test_deep_research_and_feynman_sections_exist():
    text = read_doc().lower()
    for phrase in [
        "## deep research synthesis",
        "## feynman explanation",
        "wireguard",
        "yggdrasil",
        "libp2p",
        "babel",
        "tor",
        "loopix",
        "explain it to a child",
    ]:
        assert phrase in text, f"missing refinement section or concept: {phrase}"


def test_reliable_transport_decision_has_one_normative_direction():
    text = read_doc().lower()
    assert "quic or equivalent transport behavior" in text
    assert "do not implement full quic in the first version" not in text
    assert "stop-and-wait is permitted only for bounded control exchanges" in text


def test_path_upgrade_uses_validated_migration_semantics():
    text = read_doc().lower()
    assert "path migration" in text
    assert "keep the relay path until the switch succeeds" in text
    assert "[28]" in text


def test_document_has_no_unqualified_security_promise():
    text = read_doc().lower()
    forbidden = [
        "mesh is anonymous",
        "mesh provides anonymity",
        "prevents traffic analysis",
        "prevents sybil attacks",
        "relay cannot see metadata",
    ]
    hits = [phrase for phrase in forbidden if phrase in text]
    assert not hits, f"unqualified promises found: {hits}"


def test_feynman_explanation_separates_identity_path_and_record():
    text = read_doc().lower()
    required = [
        "stable identity key",
        "local name",
        "noise ik when the peer key is known",
        "noise xx when the peer key is not known",
        "one or more fixed-size outer cells",
        "opaque token",
        "timing, total volume, or burst shape",
        "every rule needs a plain-language purpose and a precise protocol definition",
    ]
    missing = [phrase for phrase in required if phrase not in text]
    assert not missing, f"missing Feynman correction: {missing}"


def test_v1_cell_profile_has_one_size_and_clear_mtu_failure():
    text = read_doc().lower()
    assert "every v1 cell is exactly 1200 bytes" in text
    assert "smaller profiles require a new version" in text
    assert "version 1 must fail clearly when path mtu is too small" in text
    assert "| t01 | fixed cell size | every v1 cell has 1200 bytes |" in text
    assert "| t34 | path mtu failure | v1 rejects a path without validated 1200-byte capacity |" in text


def test_reliable_transport_separates_outer_nonce_and_inner_packet_number():
    text = read_doc().lower()
    assert "outer cryptographic nonce and inner transport packet number are separate counters" in text
    assert "one sequence number from the on-wire nonce" not in text


def test_cell_carries_record_fragment_without_nested_cell():
    text = read_doc().lower()
    assert "each envelope carries one protected record fragment" in text
    assert "a logical record may use one or more cells" in text
    assert "a nested 1200-byte cell cannot fit" in text


def test_document_declares_normative_authority_and_change_table():
    text = read_doc().lower()
    required = [
        "single candidate source for the proposed v1 design direction",
        "historical drafts",
        "normative change table",
        "relay context",
        "rekeying",
        "transport fallback",
    ]
    missing = [phrase for phrase in required if phrase not in text]
    assert not missing, f"missing authority control: {missing}"


def test_document_blocks_implementation_until_record_cipher_profile_is_exact():
    text = read_doc().lower()
    required = [
        "record cipher profile",
        "noise cipherstate",
        "one explicitly specified record aead layer",
        "nonce encoding",
        "associated-data encoding",
        "tag length",
        "byte-for-byte record vector",
    ]
    missing = [phrase for phrase in required if phrase not in text]
    assert not missing, f"missing cryptographic profile blocker: {missing}"


def test_document_defines_first_handshake_flight_requirements():
    text = read_doc().lower()
    required = [
        "handshake attempt identifier",
        "explicit handshake message code",
        "cookie request and response format",
        "duplicate and reordered handshake",
        "byte-for-byte handshake vector",
    ]
    missing = [phrase for phrase in required if phrase not in text]
    assert not missing, f"missing handshake interoperability rule: {missing}"
