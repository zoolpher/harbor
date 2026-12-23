/*
    Core cryptography module for harbor-core.
    Handles X25519 keypairs, shared secrets, and session encryption.
*/

use std::time::{Duration, Instant};

use blake2::Blake2s256;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand_core::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/*
    Holds an X25519 private/public keypair.
    Automatically overwrites the private key in RAM with zeros when dropped.
*/
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Keypair {
    pub(crate) secret: [u8; 32],
    #[zeroize(skip)]
    pub public: [u8; 32],
}

impl Keypair {
    /*
        Creates a brand-new random keypair using OS randomness.
        Used during initial setup and for every 2-minute key rotation.
    */
    pub fn create_random_keypair() -> Self {
        let secret_key = StaticSecret::random_from_rng(OsRng);
        let public_key = PublicKey::from(&secret_key);

        Self {
            secret: secret_key.to_bytes(),
            public: public_key.to_bytes(),
        }
    }

    /*
        Rebuilds an existing permanent keypair from a saved 32-byte private key.
        Used when the client or server restarts and loads its saved key.
    */
    pub fn load_from_saved_secret(saved_secret: [u8; 32]) -> Self {
        let secret_key = StaticSecret::from(saved_secret);
        let public_key = PublicKey::from(&secret_key);

        Self {
            secret: secret_key.to_bytes(),
            public: public_key.to_bytes(),
        }
    }

    /*
        Combines our private key with the peer's public key to get a 32-byte shared secret.
        Returns None if the peer sent a weak key that produces all zeros.
    */
    pub fn compute_shared_secret(&self, peer_public: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
        let my_secret = StaticSecret::from(self.secret);
        let their_public = PublicKey::from(*peer_public);
        let shared = my_secret.diffie_hellman(&their_public);

        if !shared.was_contributory() {
            return None;
        }

        Some(Zeroizing::new(shared.to_bytes()))
    }
}

/*
    Session keys expire after 120 seconds (2 minutes)
    to enforce Perfect Forward Secrecy.
*/
pub const REKEY_INTERVAL_SECS: u64 = 120;

/*
    Holds separate send and receive keys for one active session.
    Automatically wipes keys and nonces from RAM when dropped.
*/
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub(crate) send_key: [u8; 32],
    pub(crate) recv_key: [u8; 32],
    pub(crate) send_nonce: u64,
    #[zeroize(skip)]
    pub(crate) created_at: Instant,
}

impl SessionKeys {
    /*
        Turns a shared secret and handshake salt into two separate 32-byte keys.
        Client and server assign opposite keys to send and receive.
    */
    pub fn derive_from_shared_secret(
        shared_secret: &[u8; 32],
        salt: &[u8],
        is_client: bool,
    ) -> Option<Self> {
        let kdf = Hkdf::<Blake2s256>::new(Some(salt), shared_secret);
        let mut key_material = Zeroizing::new([0u8; 64]);

        if kdf.expand(b"harbor-v1-session-keys", &mut *key_material).is_err() {
            return None;
        }

        let mut send_key = [0u8; 32];
        let mut recv_key = [0u8; 32];

        if is_client {
            send_key.copy_from_slice(&key_material[0..32]);
            recv_key.copy_from_slice(&key_material[32..64]);
        } else {
            send_key.copy_from_slice(&key_material[32..64]);
            recv_key.copy_from_slice(&key_material[0..32]);
        }

        Some(Self {
            send_key,
            recv_key,
            send_nonce: 0,
            created_at: Instant::now(),
        })
    }

    /*
        Returns true once this session key has reached its 2-minute lifetime.
    */
    pub fn needs_rekey(&self) -> bool {
        self.created_at.elapsed() >= Duration::from_secs(REKEY_INTERVAL_SECS)
    }

    /*
        Formats a 64-bit packet counter into the 12-byte nonce
        required by ChaCha20-Poly1305 (4 zero bytes + 8 counter bytes).
    */
    fn build_nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        nonce
    }

    /*
        Encrypts plaintext and authenticates both plaintext and outer header bytes.
        Returns the counter used and the ciphertext with its 16-byte tag.
    */
    pub fn encrypt_packet(&mut self, plaintext: &[u8], aad: &[u8]) -> Option<(u64, Vec<u8>)> {
        if self.send_nonce == u64::MAX {
            return None;
        }

        let counter = self.send_nonce;
        self.send_nonce += 1;

        let nonce_bytes = Self::build_nonce(counter);
        let cipher = ChaCha20Poly1305::new((&self.send_key).into());
        let payload = Payload {
            msg: plaintext,
            aad,
        };

        let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce_bytes), payload).ok()?;
        Some((counter, ciphertext))
    }

    /*
        Verifies the 16-byte authentication tag and decrypts an incoming packet.
        Returns None if tampering, corruption, or the wrong key is detected.
    */
    pub fn decrypt_packet(&self, counter: u64, ciphertext: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let nonce_bytes = Self::build_nonce(counter);
        let cipher = ChaCha20Poly1305::new((&self.recv_key).into());
        let payload = Payload {
            msg: ciphertext,
            aad,
        };

        cipher.decrypt(Nonce::from_slice(&nonce_bytes), payload).ok()
    }
}
