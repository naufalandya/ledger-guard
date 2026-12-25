package verifier

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/naufalandya/ledger-guard/internal/domain"
)

var (
	ErrInvalidPublicKey = errors.New("invalid Ed25519 public key")
	ErrInvalidSignature = errors.New("invalid Ed25519 receipt signature")
	ErrKeyMismatch      = errors.New("receipt public key does not match trusted verifier key")
	ErrDiffHashMismatch = errors.New("receipt diff hash does not match computed dry-run diff")
)

// ReceiptSigner signs approved dry-run verification receipts using Ed25519.
type ReceiptSigner struct {
	keyID string
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
}

// NewReceiptSigner generates a fresh cryptographically secure Ed25519 keypair.
func NewReceiptSigner(keyID string) (*ReceiptSigner, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	if keyID == "" {
		keyID = "lg-ed25519-default"
	}
	return &ReceiptSigner{
		keyID: keyID,
		pub:   pub,
		priv:  priv,
	}, nil
}

// NewReceiptSignerFromSeed creates a deterministic Ed25519 signer from a 32-byte seed.
// Useful for reproducible testing, audits, and simulations.
func NewReceiptSignerFromSeed(keyID string, seed []byte) (*ReceiptSigner, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("ed25519 seed must be %d bytes, got %d", ed25519.SeedSize, len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if keyID == "" {
		keyID = "lg-ed25519-seeded"
	}
	return &ReceiptSigner{
		keyID: keyID,
		pub:   pub,
		priv:  priv,
	}, nil
}

// KeyID returns the identifier of this signing key.
func (s *ReceiptSigner) KeyID() string {
	return s.keyID
}

// PublicKey returns a copy of the Ed25519 public key.
func (s *ReceiptSigner) PublicKey() ed25519.PublicKey {
	out := make(ed25519.PublicKey, len(s.pub))
	copy(out, s.pub)
	return out
}

// PublicKeyHex returns the lowercase hex-encoded Ed25519 public key.
func (s *ReceiptSigner) PublicKeyHex() string {
	return hex.EncodeToString(s.pub)
}

// Sign populates KeyID, PublicKey, and Signature on receipt in place.
func (s *ReceiptSigner) Sign(receipt *domain.SignedReceipt) {
	receipt.KeyID = s.keyID
	receipt.PublicKey = hex.EncodeToString(s.pub)
	msg := CanonicalReceiptSigningBytes(*receipt)
	sig := ed25519.Sign(s.priv, msg)
	receipt.Signature = hex.EncodeToString(sig)
}

// VerifyReceipt cryptographically validates an Ed25519 SignedReceipt against expectedPub.
func VerifyReceipt(receipt domain.SignedReceipt, expectedPub ed25519.PublicKey) error {
	if len(expectedPub) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	pubBytes, err := hex.DecodeString(receipt.PublicKey)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	if !bytes.Equal(pubBytes, expectedPub) {
		return ErrKeyMismatch
	}
	sigBytes, err := hex.DecodeString(receipt.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	msg := CanonicalReceiptSigningBytes(receipt)
	if !ed25519.Verify(expectedPub, msg, sigBytes) {
		return ErrInvalidSignature
	}
	return nil
}

// VerifyReceiptAgainstDiff verifies both the cryptographic signature and that the receipt
// is bound to the exact DryRunDiff (detecting even a 1-minor-unit mutation).
func VerifyReceiptAgainstDiff(receipt domain.SignedReceipt, diff domain.DryRunDiff, expectedPub ed25519.PublicKey) error {
	if err := VerifyReceipt(receipt, expectedPub); err != nil {
		return err
	}
	computedHash := HashDiff(diff)
	if receipt.DiffHash != computedHash {
		return fmt.Errorf("%w: receipt=%s computed=%s", ErrDiffHashMismatch, receipt.DiffHash, computedHash)
	}
	return nil
}
