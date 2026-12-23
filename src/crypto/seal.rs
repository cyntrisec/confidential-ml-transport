use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use zeroize::Zeroize;

use super::SymmetricKey;
use crate::error::CryptoError;

/// Builds per-message AAD: `version || msg_type || flags || session_id || sequence`.
///
/// Including `msg_type` and `flags` prevents an active attacker from flipping the
/// frame type in the unencrypted header without breaking AEAD verification.
fn build_aad(
    version: u8,
    msg_type: u8,
    flags: u8,
    session_id: &[u8; 32],
    sequence: u64,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(1 + 1 + 1 + 32 + 8);
    aad.push(version);
    aad.push(msg_type);
    aad.push(flags);
    aad.extend_from_slice(session_id);
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad
}

/// Build a 12-byte nonce from a u64 counter (big-endian, left-padded with zeros).
///
/// The upper 4 bytes are always zero. This is intentional: ChaCha20 requires a
/// 12-byte nonce (RFC 8439 §2.3), and a u64 counter provides 2^64 messages per
/// session which far exceeds practical use. The zero-padded prefix follows the
/// standard counter-nonce construction.
fn build_nonce(counter: u64) -> Nonce {
    let wide_counter = u128::from(counter).to_be_bytes();
    *Nonce::from_slice(&wide_counter[4..])
}

unsafe fn wipe_value_volatile<T>(value: &mut T) {
    let ptr = value as *mut T as *mut u8;
    let size = core::mem::size_of::<T>();
    for offset in 0..size {
        core::ptr::write_volatile(ptr.add(offset), 0);
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Context for encrypting outgoing messages.
pub struct SealingContext {
    cipher: ChaCha20Poly1305,
    session_id: [u8; 32],
    sequence: u64,
}

impl Drop for SealingContext {
    fn drop(&mut self) {
        self.session_id.zeroize();
        self.sequence = 0;
        // ChaCha20Poly1305 does not impl Zeroize. Wipe the cipher state using
        // volatile byte stores so the compiler cannot elide the scrub.
        unsafe { wipe_value_volatile(&mut self.cipher) };
    }
}

impl SealingContext {
    /// Create a new encryption context from a symmetric key and session ID.
    pub fn new(key: &SymmetricKey, session_id: [u8; 32]) -> Self {
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes()).expect("key length is 32");
        Self {
            cipher,
            session_id,
            sequence: 0,
        }
    }

    /// Encrypt a plaintext payload. Returns ciphertext (includes AEAD tag)
    /// and the sequence number used (for the frame header).
    ///
    /// `msg_type` and `flags` are bound into the AEAD associated data so that
    /// an attacker cannot flip the frame type without breaking authentication.
    pub fn seal(
        &mut self,
        plaintext: &[u8],
        msg_type: u8,
        flags: u8,
    ) -> Result<(Vec<u8>, u64), CryptoError> {
        let seq = self.sequence;
        // Refuse before encrypting if there is no number left for the next
        // frame, so the last nonce can never be used twice.
        let next = seq.checked_add(1).ok_or(CryptoError::NonceOverflow)?;

        let nonce = build_nonce(seq);
        let aad = build_aad(
            crate::frame::PROTOCOL_VERSION,
            msg_type,
            flags,
            &self.session_id,
            seq,
        );

        let ciphertext = self
            .cipher
            .encrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::SealFailed)?;

        // The number is used up only once its frame exists. The receiver
        // accepts consecutive numbers only, so a number consumed by a failed
        // call would look like a missing frame and end the session.
        self.sequence = next;
        Ok((ciphertext, seq))
    }

    /// Current sequence number (next to be used).
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}

/// Context for decrypting incoming messages.
///
/// Frames are accepted strictly in order: the first one must carry sequence
/// number 0 and each following one exactly the previous number plus one. A
/// peer or a middleman can therefore neither repeat, reorder nor silently
/// remove a frame from the middle of the stream.
pub struct OpeningContext {
    cipher: ChaCha20Poly1305,
    session_id: [u8; 32],
    /// The sequence number the next accepted frame must carry. `None` once
    /// the counter space is exhausted.
    next_sequence: Option<u64>,
}

impl Drop for OpeningContext {
    fn drop(&mut self) {
        self.session_id.zeroize();
        self.next_sequence = None;
        // ChaCha20Poly1305 does not impl Zeroize. Wipe the cipher state using
        // volatile byte stores so the compiler cannot elide the scrub.
        unsafe { wipe_value_volatile(&mut self.cipher) };
    }
}

impl OpeningContext {
    /// Create a new decryption context from a symmetric key and session ID.
    pub fn new(key: &SymmetricKey, session_id: [u8; 32]) -> Self {
        let cipher = ChaCha20Poly1305::new_from_slice(key.as_bytes()).expect("key length is 32");
        Self {
            cipher,
            session_id,
            next_sequence: Some(0),
        }
    }

    /// Decrypt a ciphertext payload. Enforces strict in-order delivery.
    ///
    /// `sequence` must be exactly the next number in order, starting from 0.
    /// A lower number is rejected as [`CryptoError::SequenceReplay`], a higher
    /// one as [`CryptoError::SequenceGap`] (frames in between never arrived).
    /// A rejected frame does not advance the expected number, so the missing
    /// frame is still accepted if it arrives afterwards.
    ///
    /// `msg_type` and `flags` must match the values used during encryption;
    /// any mismatch (e.g., attacker flipping the frame type) will cause AEAD
    /// decryption to fail.
    pub fn open(
        &mut self,
        ciphertext: &[u8],
        sequence: u64,
        msg_type: u8,
        flags: u8,
    ) -> Result<Vec<u8>, CryptoError> {
        // Strict ordering: accept exactly the next sequence number.
        let expected = self.next_sequence.ok_or(CryptoError::NonceOverflow)?;
        if sequence < expected {
            return Err(CryptoError::SequenceReplay {
                received: sequence,
                // The last accepted number, as this variant has always reported.
                expected: expected - 1,
            });
        }
        if sequence > expected {
            return Err(CryptoError::SequenceGap {
                received: sequence,
                expected,
            });
        }

        let nonce = build_nonce(sequence);
        let aad = build_aad(
            crate::frame::PROTOCOL_VERSION,
            msg_type,
            flags,
            &self.session_id,
            sequence,
        );

        let plaintext = self
            .cipher
            .decrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::OpenFailed)?;

        self.next_sequence = sequence.checked_add(1);
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> SymmetricKey {
        SymmetricKey::from(rand::random::<[u8; 32]>())
    }

    fn test_session_id() -> [u8; 32] {
        rand::random()
    }

    #[test]
    fn nonce_uses_zero_prefix_and_big_endian_counter() {
        let counter = u64::MAX - 1;
        let nonce = build_nonce(counter);

        assert!(nonce[..4].iter().all(|byte| *byte == 0));
        assert_eq!(&nonce[4..], &counter.to_be_bytes());
    }

    #[test]
    fn seal_then_open() {
        let key = test_key();
        let sid = test_session_id();

        let mut sealer = SealingContext::new(&key, sid);
        let mut opener = OpeningContext::new(&key, sid);

        let plaintext = b"hello confidential world";
        let msg_type = 0x02; // Data
        let flags = 0x01; // Encrypted
        let (ciphertext, seq) = sealer.seal(plaintext, msg_type, flags).unwrap();

        let recovered = opener.open(&ciphertext, seq, msg_type, flags).unwrap();
        assert_eq!(&recovered, plaintext);
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let key = test_key();
        let sid = test_session_id();

        let mut sealer = SealingContext::new(&key, sid);
        let mut opener = OpeningContext::new(&key, sid);

        let msg_type = 0x02;
        let flags = 0x01;
        let (mut ciphertext, seq) = sealer.seal(b"secret", msg_type, flags).unwrap();
        ciphertext[0] ^= 0xFF;

        let result = opener.open(&ciphertext, seq, msg_type, flags);
        assert!(matches!(result, Err(CryptoError::OpenFailed)));
    }

    #[test]
    fn wrong_sequence_fails() {
        let key = test_key();
        let sid = test_session_id();

        let mut sealer = SealingContext::new(&key, sid);
        let mut opener = OpeningContext::new(&key, sid);

        let msg_type = 0x02;
        let flags = 0x01;
        let (ciphertext, _seq) = sealer.seal(b"secret", msg_type, flags).unwrap();

        // A number ahead of the expected one is refused before any decryption.
        let result = opener.open(&ciphertext, 999, msg_type, flags);
        assert!(matches!(
            result,
            Err(CryptoError::SequenceGap {
                received: 999,
                expected: 0
            })
        ));
    }

    /// The sequence number is part of the nonce and of the authenticated data:
    /// a frame relabelled with the number the receiver expects does not open.
    #[test]
    fn relabelled_sequence_fails_authentication() {
        let key = test_key();
        let sid = test_session_id();

        let mut sealer = SealingContext::new(&key, sid);
        let mut opener = OpeningContext::new(&key, sid);

        let msg_type = 0x02;
        let flags = 0x01;
        let (_ct0, seq0) = sealer.seal(b"first", msg_type, flags).unwrap();
        let (ct1, _seq1) = sealer.seal(b"second", msg_type, flags).unwrap();

        // Present the second frame under the first frame's number.
        let result = opener.open(&ct1, seq0, msg_type, flags);
        assert!(matches!(result, Err(CryptoError::OpenFailed)));
    }

    #[test]
    fn first_frame_must_carry_sequence_zero() {
        let key = test_key();
        let sid = test_session_id();

        let mut sealer = SealingContext::new(&key, sid);
        let mut opener = OpeningContext::new(&key, sid);

        let msg_type = 0x02;
        let flags = 0x01;
        let (ct0, seq0) = sealer.seal(b"first", msg_type, flags).unwrap();
        let (ct1, seq1) = sealer.seal(b"second", msg_type, flags).unwrap();

        // The first frame was withheld: the second one must not be accepted.
        let result = opener.open(&ct1, seq1, msg_type, flags);
        assert!(matches!(
            result,
            Err(CryptoError::SequenceGap {
                received: 1,
                expected: 0
            })
        ));

        // Nothing was accepted, so the stream can still be read in order.
        assert_eq!(opener.open(&ct0, seq0, msg_type, flags).unwrap(), b"first");
        assert_eq!(opener.open(&ct1, seq1, msg_type, flags).unwrap(), b"second");
    }

    #[test]
    fn gap_rejected() {
        let key = test_key();
        let sid = test_session_id();

        let mut sealer = SealingContext::new(&key, sid);
        let mut opener = OpeningContext::new(&key, sid);

        let msg_type = 0x02;
        let flags = 0x01;
        let (ct0, seq0) = sealer.seal(b"first", msg_type, flags).unwrap();
        let (ct1, seq1) = sealer.seal(b"second", msg_type, flags).unwrap();
        let (ct2, seq2) = sealer.seal(b"third", msg_type, flags).unwrap();

        opener.open(&ct0, seq0, msg_type, flags).unwrap();

        // The second frame is missing.
        let result = opener.open(&ct2, seq2, msg_type, flags);
        assert!(matches!(
            result,
            Err(CryptoError::SequenceGap {
                received: 2,
                expected: 1
            })
        ));

        // The refused frame did not move the expected number.
        assert_eq!(opener.open(&ct1, seq1, msg_type, flags).unwrap(), b"second");
        assert_eq!(opener.open(&ct2, seq2, msg_type, flags).unwrap(), b"third");
    }

    #[test]
    fn failed_authentication_does_not_advance_the_sequence() {
        let key = test_key();
        let sid = test_session_id();

        let mut sealer = SealingContext::new(&key, sid);
        let mut opener = OpeningContext::new(&key, sid);

        let msg_type = 0x02;
        let flags = 0x01;
        let (ct0, seq0) = sealer.seal(b"first", msg_type, flags).unwrap();

        let mut forged = ct0.clone();
        forged[0] ^= 0xFF;
        let result = opener.open(&forged, seq0, msg_type, flags);
        assert!(matches!(result, Err(CryptoError::OpenFailed)));

        // The genuine frame with the same number is still accepted.
        assert_eq!(opener.open(&ct0, seq0, msg_type, flags).unwrap(), b"first");
    }

    #[test]
    fn replay_rejected() {
        let key = test_key();
        let sid = test_session_id();

        let mut sealer = SealingContext::new(&key, sid);
        let mut opener = OpeningContext::new(&key, sid);

        let msg_type = 0x02;
        let flags = 0x01;
        let (ct0, seq0) = sealer.seal(b"first", msg_type, flags).unwrap();
        let (ct1, seq1) = sealer.seal(b"second", msg_type, flags).unwrap();

        opener.open(&ct0, seq0, msg_type, flags).unwrap();
        opener.open(&ct1, seq1, msg_type, flags).unwrap();

        let result = opener.open(&ct0, seq0, msg_type, flags);
        assert!(matches!(
            result,
            Err(CryptoError::SequenceReplay {
                received: 0,
                expected: 1
            })
        ));
    }

    #[test]
    fn sequence_increments() {
        let key = test_key();
        let sid = test_session_id();
        let mut sealer = SealingContext::new(&key, sid);

        assert_eq!(sealer.sequence(), 0);
        let (_, seq) = sealer.seal(b"a", 0x02, 0x01).unwrap();
        assert_eq!(seq, 0);
        assert_eq!(sealer.sequence(), 1);
        let (_, seq) = sealer.seal(b"b", 0x02, 0x01).unwrap();
        assert_eq!(seq, 1);
        assert_eq!(sealer.sequence(), 2);
    }

    #[test]
    fn wrong_msg_type_fails() {
        let key = test_key();
        let sid = test_session_id();

        let mut sealer = SealingContext::new(&key, sid);
        let mut opener = OpeningContext::new(&key, sid);

        let (ciphertext, seq) = sealer.seal(b"secret", 0x02, 0x01).unwrap();

        // Attempt to open with a different msg_type (type-confusion attack).
        let result = opener.open(&ciphertext, seq, 0x06, 0x01);
        assert!(matches!(result, Err(CryptoError::OpenFailed)));
    }

    #[test]
    fn wrong_flags_fails() {
        let key = test_key();
        let sid = test_session_id();

        let mut sealer = SealingContext::new(&key, sid);
        let mut opener = OpeningContext::new(&key, sid);

        let (ciphertext, seq) = sealer.seal(b"secret", 0x02, 0x01).unwrap();

        // Attempt to open with different flags (flag-flip attack).
        let result = opener.open(&ciphertext, seq, 0x02, 0x03);
        assert!(matches!(result, Err(CryptoError::OpenFailed)));
    }
}
