use super::*;

#[cfg(feature = "x25519")]
#[test]
fn rfc7748_key_agreement() {
    let alice =
        hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").unwrap();
    let bob =
        hex::decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f").unwrap();
    let shared = x25519_shared(&alice.try_into().unwrap(), &bob.try_into().unwrap()).unwrap();
    assert_eq!(
        hex::encode(shared),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );
}

#[cfg(feature = "x25519")]
#[test]
fn rejects_invalid_x25519_shares() {
    assert!(KeyShare::parse(X25519, &[0; 31], false).is_err());
    for u in [0, 1] {
        let mut peer = [0; 32];
        peer[0] = u;
        assert!(x25519_shared(&[42; 32], &peer).is_err());
    }
}

#[test]
fn every_enabled_group_matches_its_metadata() {
    // Use heap-backed scratch space in the host test only. The production
    // capacities are derived separately from the same group metadata.
    extern crate std;
    for group in GROUPS {
        let client_seed = [3; 32];
        let server_seed = [7; 32];
        let offer = KeyShare::client_offer(group.id, &client_seed).unwrap();
        let mut wire = std::vec![0; 4 + group.client_share_len];
        let mut writer = Writer::new(&mut wire);
        offer.write(&mut writer).unwrap();
        assert_eq!(writer.len(), 4 + group.client_share_len);
        assert_eq!(&wire[..2], &group.id.to_be_bytes());
        assert_eq!(&wire[2..4], &(group.client_share_len as u16).to_be_bytes());
        let offer = KeyShare::parse(group.id, &wire[4..], true).unwrap();
        let (reply, server_secret) = KeyShare::server_agree(&offer, &server_seed).unwrap();
        let mut wire = std::vec![0; 4 + group.server_share_len];
        let mut writer = Writer::new(&mut wire);
        reply.write(&mut writer).unwrap();
        assert_eq!(writer.len(), 4 + group.server_share_len);
        assert_eq!(&wire[..2], &group.id.to_be_bytes());
        assert_eq!(&wire[2..4], &(group.server_share_len as u16).to_be_bytes());
        let reply = KeyShare::parse(group.id, &wire[4..], false).unwrap();
        let client_secret = KeyShare::client_agree(&reply, &client_seed).unwrap();
        assert_eq!(client_secret.as_slice().len(), group.shared_secret_len);
        assert_eq!(client_secret.as_slice(), server_secret.as_slice());
    }
}

#[cfg(feature = "x25519mlkem768")]
mod x25519mlkem768 {
    use super::super::hybrid::x25519::scalar;
    use super::super::mlkem::hybrid_x25519_kem as kem;
    use super::*;
    use crate::tls::alert;
    use crate::types::code::CRYPTO_ERROR;

    const ILLEGAL: u64 = CRYPTO_ERROR + alert::ILLEGAL_PARAMETER as u64;

    fn offer_bytes(seed: &[u8; 32]) -> [u8; HYBRID_CLIENT_SHARE_LEN] {
        match KeyShare::client_offer(X25519MLKEM768, seed).unwrap() {
            KeyShare::HybridOffer(bytes) => bytes,
            _ => panic!("wrong share layout"),
        }
    }

    fn reply_bytes(
        offer: &[u8; HYBRID_CLIENT_SHARE_LEN],
        seed: &[u8; 32],
    ) -> ([u8; HYBRID_SERVER_SHARE_LEN], SharedSecret) {
        let share = KeyShare::parse(X25519MLKEM768, offer, true).unwrap();
        match KeyShare::server_agree(&share, seed).ok().unwrap() {
            (KeyShare::HybridReply(bytes), shared) => (bytes, shared),
            _ => panic!("wrong share layout"),
        }
    }

    fn client_secret(
        reply: &[u8; HYBRID_SERVER_SHARE_LEN],
        seed: &[u8; 32],
    ) -> Result<SharedSecret, TransportError> {
        let share = KeyShare::parse(X25519MLKEM768, reply, false).unwrap();
        KeyShare::client_agree(&share, seed)
    }

    #[test]
    fn shares_and_secret_follow_draft_layout() {
        let (client_seed, server_seed) = ([1u8; 32], [2u8; 32]);
        let offer = offer_bytes(&client_seed);
        let (reply, server_secret) = reply_bytes(&offer, &server_seed);
        let client_secret = client_secret(&reply, &client_seed).ok().unwrap();
        assert_eq!(client_secret.as_slice(), server_secret.as_slice());
        assert_eq!(client_secret.as_slice().len(), 64);

        // Recompute each part independently: ML-KEM first, then X25519,
        // in both key shares and in the shared secret.
        let (client, server) = (scalar(&client_seed), scalar(&server_seed));
        assert_eq!(offer[..MLKEM768_EK_LEN], kem::offer(&client_seed));
        assert_eq!(offer[MLKEM768_EK_LEN..], x25519_base(&client));
        assert_eq!(reply[MLKEM768_CT_LEN..], x25519_base(&server));
        let mut kem_secret = SharedSecret::EMPTY;
        let ct = reply[..MLKEM768_CT_LEN].try_into().unwrap();
        kem::client_agree(&client_seed, ct, &mut kem_secret);
        assert_eq!(client_secret.as_slice()[..32], *kem_secret.as_slice());
        let x = x25519_shared(&client, reply[MLKEM768_CT_LEN..].try_into().unwrap()).unwrap();
        assert_eq!(client_secret.as_slice()[32..], x);
    }

    #[test]
    fn ephemeral_keys_depend_on_the_seed() {
        assert_ne!(offer_bytes(&[1; 32]), offer_bytes(&[3; 32]));
        let offer = offer_bytes(&[1; 32]);
        assert_ne!(
            reply_bytes(&offer, &[2; 32]).0,
            reply_bytes(&offer, &[4; 32]).0
        );
    }

    #[test]
    fn rejects_wrong_share_lengths() {
        let zeros = [0u8; HYBRID_CLIENT_SHARE_LEN + 1];
        for (len, from_client) in [
            (HYBRID_CLIENT_SHARE_LEN - 1, true),
            (HYBRID_CLIENT_SHARE_LEN + 1, true),
            (HYBRID_SERVER_SHARE_LEN, true),
            (HYBRID_SERVER_SHARE_LEN - 1, false),
            (HYBRID_SERVER_SHARE_LEN + 1, false),
            (HYBRID_CLIENT_SHARE_LEN, false),
        ] {
            let err = KeyShare::parse(X25519MLKEM768, &zeros[..len], from_client)
                .err()
                .unwrap();
            assert_eq!(err.code, ILLEGAL, "len {len}");
            assert_eq!(err.reason, "tls: bad X25519MLKEM768 share");
        }
    }

    #[test]
    fn server_runs_encapsulation_key_check() {
        let mut offer = offer_bytes(&[1; 32]);
        // Two 12-bit coefficients of 0xfff, above q = 3329 (FIPS 203 §7.2).
        offer[..3].fill(0xff);
        let share = KeyShare::parse(X25519MLKEM768, &offer, true).unwrap();
        let err = KeyShare::server_agree(&share, &[2; 32]).err().unwrap();
        assert_eq!(err.code, ILLEGAL);
        assert_eq!(err.reason, "tls: invalid ML-KEM encapsulation key");
    }

    #[test]
    fn rejects_all_zero_x25519_part() {
        let mut offer = offer_bytes(&[1; 32]);
        let (mut reply, _) = reply_bytes(&offer, &[2; 32]);
        offer[MLKEM768_EK_LEN..].fill(0);
        let share = KeyShare::parse(X25519MLKEM768, &offer, true).unwrap();
        let err = KeyShare::server_agree(&share, &[2; 32]).err().unwrap();
        assert_eq!(err.code, ILLEGAL);
        reply[MLKEM768_CT_LEN..].fill(0);
        let err = client_secret(&reply, &[1; 32]).err().unwrap();
        assert_eq!(err.code, ILLEGAL);
        assert_eq!(err.reason, "tls: all-zero X25519 shared secret");
    }

    #[test]
    fn tampered_ciphertext_yields_a_different_secret() {
        let offer = offer_bytes(&[1; 32]);
        let (mut reply, server_secret) = reply_bytes(&offer, &[2; 32]);
        reply[0] ^= 1;
        // Implicit rejection: no error here; the Finished check fails later.
        let client_secret = client_secret(&reply, &[1; 32]).ok().unwrap();
        assert_ne!(
            client_secret.as_slice()[..32],
            server_secret.as_slice()[..32]
        );
        assert_eq!(
            client_secret.as_slice()[32..],
            server_secret.as_slice()[32..]
        );
    }
}
