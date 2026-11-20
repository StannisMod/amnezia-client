package twohophealth

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
)

// Identity is private host state, never a device-profile object.
type Identity struct {
	Version    int    `json:"version"`
	PairID     string `json:"pairId"`
	AdminKey   []byte `json:"adminKey"`
	SigningKey []byte `json:"signingKey"`
}

// PublicIdentity cannot serialize the administrative or signing secret.
type PublicIdentity struct {
	Version   int    `json:"version"`
	PairID    string `json:"pairId"`
	PublicKey []byte `json:"publicKey"`
}

func NewIdentity(pairID string) (*Identity, error) {
	if !pairPattern.MatchString(pairID) || strings.ReplaceAll(pairID, "-", "") == strings.Repeat("0", 32) {
		return nil, errors.New("invalid pair identity")
	}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errors.New("exit identity generation failed")
	}
	adminKey := make([]byte, 32)
	if _, err = rand.Read(adminKey); err != nil {
		return nil, errors.New("administrative identity generation failed")
	}
	return &Identity{Version: 1, PairID: pairID, AdminKey: adminKey, SigningKey: signingKey}, nil
}

func (i *Identity) Validate(pairID string) error {
	if i == nil || i.Version != 1 || i.PairID != pairID || len(i.AdminKey) != 32 {
		return errors.New("invalid private pair identity")
	}
	if _, err := NewSigner(i.PairID, ed25519.PrivateKey(i.SigningKey)); err != nil {
		return errors.New("invalid private pair identity")
	}
	return nil
}

func (i *Identity) Public() (PublicIdentity, error) {
	if i == nil {
		return PublicIdentity{}, errors.New("invalid private pair identity")
	}
	if err := i.Validate(i.PairID); err != nil {
		return PublicIdentity{}, err
	}
	return PublicIdentity{Version: 1, PairID: i.PairID,
		PublicKey: append([]byte(nil), i.SigningKey[ed25519.SeedSize:]...)}, nil
}
