/*
    crypto.rs module

    keeps the code clean instead of cramming everything into lib.rs
*/ 

use rand_core::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Keypair {
    pub(crate) secret: [u8; 32],
    #[zeroize(skip)]
    pub public: [u8; 32],
}

impl Keypair {
    pub fn generate() -> Self {
        let secret_key = StaticSecret::random_from_rng(OsRng);
        let public_key = PublicKey::from(&secret_key);

        Self {
            secret: secret_key.to_bytes(),
            public: public_key.to_bytes(),
        }
    }
}