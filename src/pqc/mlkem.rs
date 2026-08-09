use core::fmt;
use ml_kem::{
    Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey, Kem, KeyExport, KeyInit,
    MlKem1024, TryKeyInit,
};

#[derive(Clone)]
pub struct SecretKey(Vec<u8>);

#[derive(Clone)]
pub struct PublicKey(Vec<u8>);

#[derive(Clone)]
pub struct Ciphertext(Vec<u8>);

#[derive(Clone)]
pub struct SharedSecret([u8; 32]);

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([redacted])")
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PublicKey([redacted])")
    }
}

impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ciphertext([redacted])")
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret([redacted])")
    }
}

impl SecretKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl PublicKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Ciphertext {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SharedSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

pub struct MlKem;

impl MlKem {
    pub fn new() -> Self {
        Self
    }

    pub fn keypair() -> (SecretKey, PublicKey) {
        let (dk, ek) = MlKem1024::generate_keypair();
        (
            SecretKey(dk.to_bytes().as_slice().to_vec()),
            PublicKey(ek.to_bytes().as_slice().to_vec()),
        )
    }

    pub fn encapsulate(pk: &[u8]) -> (SharedSecret, Ciphertext) {
        let ek = EncapsulationKey::<MlKem1024>::new_from_slice(pk)
            .expect("invalid ML-KEM-1024 encapsulation key");
        let (ct, ss) = ek.encapsulate();
        (
            SharedSecret(
                ss.as_slice()
                    .try_into()
                    .expect("ML-KEM-1024 shared secret must be 32 bytes"),
            ),
            Ciphertext(ct.as_slice().to_vec()),
        )
    }

    pub fn decapsulate(ct: &[u8], sk: &[u8]) -> SharedSecret {
        let dk = DecapsulationKey::<MlKem1024>::new_from_slice(sk)
            .expect("invalid ML-KEM-1024 decapsulation key");
        let ss = dk
            .decapsulate_slice(ct)
            .expect("invalid ML-KEM-1024 ciphertext");
        SharedSecret(
            ss.as_slice()
                .try_into()
                .expect("ML-KEM-1024 shared secret must be 32 bytes"),
        )
    }

    pub const fn public_key_bytes() -> usize {
        1568
    }

    pub const fn secret_key_bytes() -> usize {
        64
    }

    pub const fn ciphertext_bytes() -> usize {
        1568
    }

    pub const fn shared_secret_bytes() -> usize {
        32
    }
}

impl Default for MlKem {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair() {
        let (sk, pk) = MlKem::keypair();
        assert_eq!(sk.as_bytes().len(), MlKem::secret_key_bytes());
        assert_eq!(pk.as_bytes().len(), MlKem::public_key_bytes());
    }

    #[test]
    fn test_roundtrip() {
        let (sk, pk) = MlKem::keypair();
        let (ss1, ct) = MlKem::encapsulate(pk.as_bytes());
        let ss2 = MlKem::decapsulate(ct.as_bytes(), sk.as_bytes());
        assert_eq!(ss1.as_ref(), ss2.as_ref());
    }
}
