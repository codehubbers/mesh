// SPDX-License-Identifier: Apache-2.0

//! Known-answer tests for sealing and rekeying.
//!
//! Every expected value here was produced by a separate implementation, not by
//! this crate: `known_answers.py` next to this file prints them using Python's
//! `cryptography`, which wraps OpenSSL. Another implementation of WIRE_FORMAT.md
//! should reproduce them byte for byte.

use std::vec::Vec;

use mesh_wire::{CELL_SIZE, Cell, HEADER_SIZE};

use super::{Plaintext, SESSION, at, key, key_at, nonce, pattern};
use crate::cipher::{ChaChaPoly, TransportCipher};
use crate::params::Params;
use crate::receiver::Receiver;
use crate::sender::Sender;
use crate::{Instant, KeySlot, Nonce, PLAINTEXT_SIZE};

const START: Instant = Instant::from_millis(0);

fn unhex(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_digit(16).unwrap() as u8)
        .collect();
    assert!(digits.len().is_multiple_of(2));
    digits
        .chunks(2)
        .map(|pair| (pair[0] << 4) | pair[1])
        .collect()
}

/// The first cell a sender emits when it starts from this key epoch and nonce.
fn seal_one(key_epoch: u64, first: Nonce, plaintext: &Plaintext) -> Cell {
    let key = key_at(key_epoch);
    Sender::starting_at(ChaChaPoly, key, SESSION, first, Params::V1, START)
        .seal(plaintext, START)
        .unwrap()
}

/// Checks the header, the first 16 ciphertext bytes and the tag. The tag
/// covers every byte in between.
fn assert_cell(cell: &Cell, header: &str, first_block: &str, tag: &str) {
    let bytes = cell.as_bytes();
    assert_eq!(bytes[..HEADER_SIZE], unhex(header));
    assert_eq!(bytes[HEADER_SIZE..HEADER_SIZE + 16], unhex(first_block));
    assert_eq!(bytes[CELL_SIZE - 16..], unhex(tag));
}

/// `Rekey()` is Noise's: encrypt 32 zero bytes under nonce 2^64 - 1 with no
/// associated data, and keep the first 32 bytes.
#[test]
fn rekey_chain_matches_the_noise_definition() {
    let expected = [
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "50835543a205b22c9323f2022bc4f67d838f90e61d5ccf33c4513e01f85b5042",
        "30fe3726fa0f864af01d15663c77f95e490e30143788af57e90d56fb9aa71609",
        "83a272a70ec674e16167ca927f6556225f00403ccf784202ea421eec6250d359",
    ];
    let mut current = key();
    for (epoch, hex) in expected.iter().enumerate() {
        assert_eq!(current.expose_secret()[..], unhex(hex), "epoch {epoch}");
        current = ChaChaPoly.rekey(&current).unwrap();
    }
}

/// Epoch and sequence sit in header bytes 20 to 27, sequence first, and the
/// same eight bytes end the AEAD nonce.
#[test]
fn nonce_layout_on_the_wire_and_in_the_aead() {
    let nonce = Nonce::from_u64(0x0807_0605_0403_0201);
    assert_eq!(nonce.epoch(), 0x0807_0605_0403);
    assert_eq!(nonce.sequence(), 0x0201);
    assert_eq!(
        Nonce::from_parts(nonce.epoch(), nonce.sequence()),
        Some(nonce)
    );
    assert_eq!(nonce.to_aead_nonce(), [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);

    let cell = seal_one(0, nonce, &pattern());
    assert_eq!(cell.as_bytes()[20..22], [1, 2]);
    assert_eq!(cell.as_bytes()[22..28], [3, 4, 5, 6, 7, 8]);

    assert_eq!(Nonce::from_parts(Nonce::MAX_EPOCH + 1, 0), None);
    assert_eq!(
        Nonce::from_parts(Nonce::MAX_EPOCH, u16::MAX),
        Some(Nonce::RESERVED)
    );
}

/// All 1200 bytes of one cell: key epoch 1, sequence 2, session id a0..af,
/// plaintext byte i = i mod 251.
#[test]
fn canonical_sealed_cell_matches_the_byte_vector() {
    let expected = unhex(CANONICAL_CELL);
    assert_eq!(expected.len(), CELL_SIZE);

    let cell = seal_one(1, nonce(1, 2), &pattern());
    assert_eq!(cell.as_bytes().as_slice(), expected.as_slice());

    let mut receiver = Receiver::starting_at(ChaChaPoly, key_at(1), SESSION, 1, Params::V1, START);
    let opened = receiver
        .open(&Cell::parse(&expected).unwrap(), START)
        .unwrap();
    assert_eq!(opened.plaintext(), &pattern());
    assert_eq!(opened.nonce(), nonce(1, 2));
    assert_eq!(opened.slot(), KeySlot::Current);
}

/// The last cell of epoch 0 and the first of epoch 1, from one sender that
/// crosses the boundary after an authenticated ACK.
#[test]
fn cells_on_both_sides_of_an_epoch_boundary() {
    let first = nonce(0, u16::MAX);
    let mut sender = Sender::starting_at(ChaChaPoly, key(), SESSION, first, Params::V1, START);
    sender.on_epoch_ack(0, START).unwrap();
    assert_cell(
        &sender.seal(&pattern(), at(1)).unwrap(),
        "01010000a0a1a2a3a4a5a6a7a8a9aaabacadaeafffff000000000000",
        "1f731e16e27b50e3b81d4df294948eac",
        "503f8d1d27b82d171eb907a4f180a110",
    );
    assert_cell(
        &sender.seal(&pattern(), at(2)).unwrap(),
        "01010000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0000010000000000",
        "62f22e5e675ef75e0f5fd824fa91196a",
        "8c71f4cdc1ff9e97909573813e2b6a5c",
    );
}

/// Nonces with eight distinct bytes, and the largest one a message may use.
#[test]
fn cells_at_unusual_nonces() {
    assert_cell(
        &seal_one(0, Nonce::from_u64(0x0807_0605_0403_0201), &pattern()),
        "01010000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0102030405060708",
        "efe7a7fba189ae9b18b6e2dd86e12951",
        "e98a477f62cbe8ed07dcd4f7fba9dd3a",
    );
    assert_cell(
        &seal_one(0, Nonce::LAST_USABLE, &pattern()),
        "01010000a0a1a2a3a4a5a6a7a8a9aaabacadaeaffeffffffffffffff",
        "501638062838879352f7300e86040d7f",
        "c5803607701f05788f4fd8790653f6c3",
    );
}

/// Reserved bytes are ignored, so a cell that sets them still opens. They are
/// also part of the header, so they are authenticated like the rest of it.
#[test]
fn cell_with_nonzero_reserved_bytes() {
    let mut wire = *seal_one(0, nonce(0, 5), &pattern()).as_bytes();
    wire[2..4].copy_from_slice(&[0xaa, 0x55]);
    let mut receiver = Receiver::new(ChaChaPoly, key(), SESSION, Params::V1, START);
    let tampered = Cell::parse(&wire).unwrap();
    assert!(receiver.open(&tampered, START).is_err());

    let mut buffer = pattern();
    let tag = ChaChaPoly
        .seal(&key(), nonce(0, 5), tampered.header(), &mut buffer)
        .unwrap();
    wire[HEADER_SIZE..HEADER_SIZE + PLAINTEXT_SIZE].copy_from_slice(&buffer);
    wire[HEADER_SIZE + PLAINTEXT_SIZE..].copy_from_slice(&tag);
    let cell = Cell::parse(&wire).unwrap();
    assert_cell(
        &cell,
        "0101aa55a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0500000000000000",
        "230994094120413983a3334329b83eac",
        "459a230c728c0a68159363522ada9a8d",
    );
    assert_eq!(receiver.open(&cell, START).unwrap().plaintext(), &pattern());
}

const CANONICAL_CELL: &str = "
01010000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0200010000000000
16e7eea3804b0245d87fdd3d6cceae3da3ef88c80143ab676fd2681fd707fab92ced28674642b9e3
03423ee852c644fafed1484b331c3905fe4bdd89622e4e701213a11a9634eba385077807a64f4c91
9f19115b96a7c7268c82fa7c0251bdbd9227ed0a881d608a2ab596567ecaab510844ea9fdfae056b
1560ceb42aba0eaf79fb7979fcdb0b615c3446d58d02f3bf90cfd2a84ca34a9704483697bb5e887c
d4f1992c88fd3ff4b6841e01ceed9d90eb5d8452dc97a589b8181158240590b9e53adb31b1f683f7
7acd469bb45fd6ebfb3646f3e5bd3c1efb39d85d43ca17b326487df19a372dc4232ba63f3ce2fff9
8af59d66234c9b06178453bd70013f62789dd3b17a63d420070f788d4ea7bd97bcb7f6146d240e85
0661f3a5b2696e2240c3708339d9afc26fde536aa6c58071ff6793e53dca15358808de142876cff0
3824918a00aa35c0a9086382a88625c22f88d325e9bd9a675e3f4794138245dd664fc4d9229bc48d
d3ce95be233283c6de30670f6fde95965ec6d11e8c49a12f1171f4babeaffba84a9d52a28918c177
0e79bdbbeb24dfa4f0b252b80f929071a1ae29f991c64dd42eb403677e425bc9f0e115c940c0eef5
4875fe56dfbdcdec50803ff98abd5daf719b34815c07f6282cfeb772c6d40387c35f40cac4e11e28
3e00a3c1df904819508504341f583cf4ab4981c8807a3307cc136811ab4eacb302a7c5a28626b9e9
23f8f974e88865c8a6accec43a57c9f214dfd233d299e341f0d02a7cfc1b59182643c8acc18e8f1a
6833ff40e40bc2acd8c082e4ada6b00d20329ace9832508a04f7fda89cda8a5d3c6f9bd2e4f67e12
8f039eed0716bde1b6d80588fad07ac9094e4a2a2bcf8a3feff01bf1cdadda8a5f2b2ad3ba572671
a4dc6fd090a430794710c2496c73933663abcd821a9c8f08012fbafd8617edbb080a9e57b4b459ae
e907171113a44888bbc0c5f97952a0d2e0769a070c72b602bde700d63a3ec23fe4aeb0c208d14aa1
0a8b6eb86219ee14694767bc6fc7f2a15bd5dd838999189405949c60b7a09ce24c1100f7c729f779
0c155b0304cf01349d25bb8f273bacabdab63c503d3abb3c4a56704809d82464d3ba849c04f943bb
8e8b6052137dc1c4ceee4c982d0b013b5738d46a9609e91f45eea94c49357b84e9d0bacc06f19f87
b2510e5cc0c05bc6d132ead20a34a39ef2d8a9e4772ce0cf84508d427f9eaed94cba06bdd51f1234
82f56278713b0d11a83657e376bf6df9cfe0ef642342dda6be35088dd6749b7850a14a842e85dbd2
8bd33dce82b841e87e0e22d73f45a0168282ec0628209b1450cae63d5a6f9044d31f8519cd8f49bc
a731a1de35d2da02585fa8e989d8538a7863f5823cef581a0a2b8b16a00341ed2be6897f46edde37
117900839d8f1eb240aebd329b5eb71e3ac4206cd41adbc7b141a120a7fe1e3e4fa7ce9951628a87
b928c44f2a0ebde69cfc3d607fe43d8fc01c693e90930eae78b29e4425a9440908d126774c0c431b
b38f1cb73891c001be95a1ee7936a33b7105aca4da55ecb710fb60e67595426bcb2bcdce05db5c65
d789685823a3d34d0b6887f73e0f60d63404794570322f16801b7f3bc66ca209610b8f43f965c0dc
08f78328d3fd6270492d6138
";
