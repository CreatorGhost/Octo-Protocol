//! Cross-library EIP-55 and signature-recovery fixtures.
//!
//! Every vector below is public and deterministic, and comes from a source independent of this
//! crate: the EIP-55 specification examples, the secp256k1 generator point and the well-known
//! addresses of private scalars 1..=3 (published in the SEC 2 / go-ethereum / ethers.js test
//! suites), and the public Hardhat/Foundry development mnemonic with its published BIP-44
//! addresses. No secret key material is embedded: scalars 1..=3 are trivially public and the
//! mnemonic is the published development phrase.
//!
//! Failure paths use `is_err()` rather than naming a concrete error type, so the assertions pin the
//! behaviour (reject) and not the error enum.

use k256::elliptic_curve::sec1::ToEncodedPoint;
use octo_evm_core::address::{validate_address, Address};
use octo_evm_core::derive::{derive_signing_key, evm_derivation_path};
use octo_evm_core::signer::{personal_message_digest, recover_address, EvmSigner};
use sha3::{Digest, Keccak256};

/// EIP-55 specification examples (mixed-case, all-caps, all-lowercase checksum forms).
const EIP55_VECTORS: [&str; 8] = [
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    "0x52908400098527886E0F7030069857D2E4169EE7",
    "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
    "0xde709f2102306220921060314715629080e2fb77",
    "0x27b1fdb04752bbc536007a920d24acb045561c26",
];

/// Private scalar `n` (1..=3) and the address every secp256k1 implementation derives for it.
const SCALAR_ADDRESSES: [(u8, &str); 3] = [
    (1, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"),
    (2, "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF"),
    (3, "0x6813Eb9362372EEF6200f3b1dbC3f819671cBA69"),
];

/// Published development mnemonic and the BIP-44 `m/44'/60'/0'/0/{i}` addresses it yields.
const DEV_MNEMONIC: &str = "test test test test test test test test test test test junk";
const DEV_ADDRESSES: [&str; 3] = [
    "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
    "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
];

/// secp256k1 group order `n`, halved (floor): the largest "low-s" value (EIP-2).
const HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B,
    0x20, 0xA0,
];

fn scalar(n: u8) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[31] = n;
    bytes
}

fn signer_for_scalar(n: u8) -> EvmSigner {
    EvmSigner::from_bytes(&scalar(n)).expect("scalars 1..=3 are valid secp256k1 keys")
}

fn digest_of(label: &str) -> [u8; 32] {
    Keccak256::digest(label.as_bytes()).into()
}

fn dev_seed() -> Vec<u8> {
    bip39::Seed::new(
        &bip39::Mnemonic::from_phrase(DEV_MNEMONIC, bip39::Language::English).unwrap(),
        "",
    )
    .as_bytes()
    .to_vec()
}

// ---------------------------------------------------------------------------------------------
// EIP-55 checksum
// ---------------------------------------------------------------------------------------------

#[test]
fn eip55_specification_vectors_validate_and_re_encode_identically() {
    for vector in EIP55_VECTORS {
        let address = validate_address(vector).unwrap_or_else(|e| panic!("{vector}: {e}"));

        assert_eq!(address.to_checksum_string(), vector, "re-encode of {vector}");
    }
}

#[test]
fn eip55_lowercase_and_unprefixed_forms_re_encode_to_the_checksum_form() {
    for vector in EIP55_VECTORS {
        let lower = vector.to_ascii_lowercase();
        let unprefixed = &vector[2..];

        assert_eq!(validate_address(&lower).unwrap().to_checksum_string(), vector);
        assert_eq!(validate_address(unprefixed).unwrap().to_checksum_string(), vector);
    }
}

#[test]
fn eip55_single_letter_case_flip_is_rejected_for_every_vector() {
    for vector in EIP55_VECTORS {
        let position = vector[2..]
            .char_indices()
            .find(|(_, c)| c.is_ascii_alphabetic())
            .map(|(i, _)| i + 2)
            .expect("every vector contains a hex letter");
        let mut flipped = vector.to_string();
        let original = flipped.remove(position);
        let swapped = if original.is_ascii_uppercase() {
            original.to_ascii_lowercase()
        } else {
            original.to_ascii_uppercase()
        };
        flipped.insert(position, swapped);

        assert!(
            validate_address(&flipped).is_err(),
            "{flipped} must fail the EIP-55 checksum"
        );
    }
}

#[test]
fn eip55_malformed_lengths_and_characters_are_rejected() {
    let valid = EIP55_VECTORS[0];
    assert!(validate_address(&valid[..valid.len() - 1]).is_err(), "39 hex chars");
    assert!(validate_address(&format!("{valid}0")).is_err(), "41 hex chars");
    assert!(validate_address("0x").is_err(), "empty body");
    assert!(
        validate_address("0xZAAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").is_err(),
        "non-hex character"
    );
}

#[test]
fn keccak256_of_empty_input_matches_the_published_constant() {
    // The EIP-55 checksum is built on Keccak-256 (not NIST SHA3-256).
    let digest = Keccak256::digest(b"");

    assert_eq!(
        hex::encode(digest),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
}

// ---------------------------------------------------------------------------------------------
// Derivation
// ---------------------------------------------------------------------------------------------

#[test]
fn private_scalars_one_to_three_derive_the_published_addresses() {
    for (n, expected) in SCALAR_ADDRESSES {
        let address = signer_for_scalar(n).address();

        assert_eq!(address.to_checksum_string(), expected, "scalar {n}");
        assert_eq!(address, validate_address(expected).unwrap());
    }
}

#[test]
fn scalar_one_public_key_is_the_secp256k1_generator_point() {
    let signer = signer_for_scalar(1);

    assert_eq!(
        hex::encode_upper(signer.public_key_uncompressed()),
        "0479BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798\
         483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"
    );
    assert_eq!(
        hex::encode_upper(signer.public_key_compressed()),
        "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"
    );
}

#[test]
fn address_is_the_last_twenty_keccak_bytes_of_the_uncompressed_key_body() {
    let signer = signer_for_scalar(2);
    let public_key = signer.public_key_uncompressed();

    let from_key = Address::from_uncompressed_public_key(&public_key).unwrap();
    let hash = Keccak256::digest(&public_key[1..]);

    assert_eq!(from_key, signer.address());
    assert_eq!(from_key.as_bytes()[..], hash[12..]);
}

#[test]
fn malformed_public_keys_are_rejected() {
    let signer = signer_for_scalar(1);
    let public_key = signer.public_key_uncompressed();

    assert!(Address::from_uncompressed_public_key(&public_key[..64]).is_err(), "64 bytes");
    assert!(
        Address::from_uncompressed_public_key(&signer.public_key_compressed()).is_err(),
        "compressed form"
    );
    let mut bad_prefix = public_key;
    bad_prefix[0] = 0x02;
    assert!(Address::from_uncompressed_public_key(&bad_prefix).is_err(), "wrong prefix byte");
}

#[test]
fn zero_and_out_of_range_scalars_are_not_valid_keys() {
    assert!(EvmSigner::from_bytes(&[0u8; 32]).is_err(), "zero");
    assert!(EvmSigner::from_bytes(&[0xFF; 32]).is_err(), ">= group order");
}

#[test]
fn bip44_path_and_development_mnemonic_yield_the_published_addresses() {
    let seed = dev_seed();

    for (index, expected) in DEV_ADDRESSES.iter().enumerate() {
        let index = u32::try_from(index).unwrap();
        assert_eq!(
            evm_derivation_path(index).unwrap().to_string(),
            format!("m/44'/60'/0'/0/{index}")
        );

        let key = derive_signing_key(&seed, index).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let address = Address::from_uncompressed_public_key(point.as_bytes()).unwrap();

        assert_eq!(address.to_checksum_string(), *expected, "index {index}");
    }
}

// ---------------------------------------------------------------------------------------------
// Signature recovery
// ---------------------------------------------------------------------------------------------

#[test]
fn recovery_returns_the_signer_address_for_every_published_scalar() {
    for (n, expected) in SCALAR_ADDRESSES {
        let signer = signer_for_scalar(n);
        let digest = digest_of("octo cross-library recovery vector");

        let signature = signer.sign_digest_bytes(&digest).unwrap();
        let recovered = recover_address(&digest, &signature).unwrap();

        assert_eq!(recovered.to_checksum_string(), expected, "scalar {n}");
    }
}

#[test]
fn signatures_are_deterministic_low_s_with_a_zero_or_one_recovery_id() {
    let signer = signer_for_scalar(1);

    for label in ["a", "b", "octo", "", "0123456789"] {
        let digest = digest_of(label);
        let first = signer.sign_digest(&digest).unwrap();
        let second = signer.sign_digest(&digest).unwrap();

        assert_eq!(first, second, "RFC 6979 signing must be deterministic for {label:?}");
        assert!(first.s <= HALF_ORDER, "s must be low (EIP-2) for {label:?}");
        assert!(first.v <= 1, "recovery id must be 0 or 1 for {label:?}");
        assert_eq!(first.to_bytes()[64], first.v);
    }
}

#[test]
fn recovery_does_not_return_the_signer_for_a_different_digest() {
    let signer = signer_for_scalar(2);
    let signature = signer.sign_digest_bytes(&digest_of("signed")).unwrap();

    let recovered = recover_address(&digest_of("not signed"), &signature);

    assert!(recovered.map(|a| a != signer.address()).unwrap_or(true));
}

#[test]
fn flipping_the_recovery_id_never_recovers_the_signer() {
    let signer = signer_for_scalar(3);
    let digest = digest_of("flip v");
    let mut signature = signer.sign_digest_bytes(&digest).unwrap();
    signature[64] ^= 1;

    let recovered = recover_address(&digest, &signature);

    assert!(recovered.map(|a| a != signer.address()).unwrap_or(true));
}

#[test]
fn recovery_rejects_out_of_range_recovery_ids_and_degenerate_scalars() {
    let signer = signer_for_scalar(1);
    let digest = digest_of("boundary");
    let valid = signer.sign_digest_bytes(&digest).unwrap();

    for v in [2u8, 3, 27, 28, 255] {
        let mut signature = valid;
        signature[64] = v;
        assert!(recover_address(&digest, &signature).is_err(), "v = {v}");
    }

    let mut zero_r = valid;
    zero_r[..32].fill(0);
    assert!(recover_address(&digest, &zero_r).is_err(), "r = 0");

    let mut zero_s = valid;
    zero_s[32..64].fill(0);
    assert!(recover_address(&digest, &zero_s).is_err(), "s = 0");

    let mut overflow_r = valid;
    overflow_r[..32].fill(0xFF);
    assert!(recover_address(&digest, &overflow_r).is_err(), "r >= group order");
}

#[test]
fn personal_message_digest_matches_the_eip191_reference_vector() {
    // `ethers.hashMessage("hello world")` / `web3.eth.accounts.hashMessage("hello world")`.
    assert_eq!(
        hex::encode(personal_message_digest(b"hello world")),
        "d9eba16ed0ecae432b71fe008c98cc872bb4cc214d3220a36f365326cf807d68"
    );
}

#[test]
fn personal_message_signature_recovers_the_signer_address() {
    let signer = signer_for_scalar(1);
    let message = b"hello world";

    let parts = signer.sign_personal_message(message).unwrap();
    let recovered = recover_address(&personal_message_digest(message), &parts.to_bytes()).unwrap();

    assert_eq!(recovered.to_checksum_string(), SCALAR_ADDRESSES[0].1);
}
