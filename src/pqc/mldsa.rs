use core::fmt;
use ml_dsa::{
    Generate, KeyExport, KeyInit, Keypair, MlDsa87, Signature as MlDsaSignature, Signer,
    SigningKey, Verifier, VerifyingKey,
};

#[derive(Clone)]
pub struct SecretKey(Vec<u8>);

#[derive(Clone)]
pub struct PublicKey(Vec<u8>);

#[derive(Clone)]
pub struct Signature(Vec<u8>);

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

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature([redacted])")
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

impl Signature {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

pub struct MlDsa;

impl MlDsa {
    pub fn new() -> Self {
        Self
    }

    pub fn keypair() -> (SecretKey, PublicKey) {
        let sk = SigningKey::<MlDsa87>::generate();
        let vk = sk.verifying_key();
        (
            SecretKey(sk.to_seed().as_slice().to_vec()),
            PublicKey(vk.to_bytes().as_slice().to_vec()),
        )
    }

    pub fn sign(msg: &[u8], sk: &[u8]) -> Signature {
        let key = SigningKey::<MlDsa87>::new_from_slice(sk).expect("invalid ML-DSA-87 signing key");
        let sig = key.sign(msg);
        Signature(sig.encode().as_slice().to_vec())
    }

    pub fn verify(msg: &[u8], sig: &[u8], pk: &[u8]) -> bool {
        let vk =
            VerifyingKey::<MlDsa87>::new_from_slice(pk).expect("invalid ML-DSA-87 verifying key");
        let sig_obj = MlDsaSignature::try_from(sig).expect("invalid ML-DSA-87 signature");
        vk.verify(msg, &sig_obj).is_ok()
    }

    pub const fn public_key_bytes() -> usize {
        2592
    }

    pub const fn secret_key_bytes() -> usize {
        32
    }

    pub const fn signature_bytes() -> usize {
        4627
    }
}

impl Default for MlDsa {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair() {
        let (sk, pk) = MlDsa::keypair();
        assert_eq!(sk.as_bytes().len(), MlDsa::secret_key_bytes());
        assert_eq!(pk.as_bytes().len(), MlDsa::public_key_bytes());
    }

    #[test]
    fn test_sign_verify() {
        let (sk, pk) = MlDsa::keypair();
        let msg = b"test message";
        let sig = MlDsa::sign(msg, sk.as_bytes());
        assert!(MlDsa::verify(msg, sig.as_bytes(), pk.as_bytes()));
    }

    #[test]
    fn test_wrong_key_fails() {
        let (sk, _pk) = MlDsa::keypair();
        let (_sk2, pk2) = MlDsa::keypair();
        let msg = b"test message";
        let sig = MlDsa::sign(msg, sk.as_bytes());
        assert!(!MlDsa::verify(msg, sig.as_bytes(), pk2.as_bytes()));
    }
}
