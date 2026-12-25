package main

// Checks that an order was signed by a security key or a passkey (WebAuthn),
// by a person who proved to be there with a fingerprint, a face or a PIN.
// This file is the same in CISOTK (vue-api/internal/engines/cerberus).

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"
)

// Proof is what the browser gives back when somebody signs an order.
type Proof struct {
	Key    []byte `json:"key"`    // the public key (SPKI)
	Auth   []byte `json:"auth"`   // authenticator data
	Client []byte `json:"client"` // client data, as JSON
	Sig    []byte `json:"sig"`
}

// Challenge is what the security key signs: the exact text of the order.
func Challenge(order []byte) string {
	h := sha256.Sum256(append([]byte("cisotk-cerberus-order-2\n"), order...))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Fingerprint names a security key.
func Fingerprint(key []byte) string { h := sha256.Sum256(key); return hex.EncodeToString(h[:]) }

// ReadKey accepts the kinds of keys that passkeys use.
func ReadKey(spki []byte) (any, error) {
	if len(spki) > 2048 {
		return nil, errors.New("unknown kind of security key")
	}
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, errors.New("unknown kind of security key")
	}
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			return k, nil
		}
	case ed25519.PublicKey:
		return k, nil
	case *rsa.PublicKey:
		if k.N.BitLen() >= 2048 && k.N.BitLen() <= 4096 {
			return k, nil
		}
	}
	return nil, errors.New("unknown kind of security key")
}

// SiteName is the name a passkey is tied to: the host of CISOTK's address.
func SiteName(site string) (string, error) {
	u, err := url.Parse(site)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return "", errors.New("the address of CISOTK should look like https://ciso-toolkit.com")
	}
	h := strings.ToLower(u.Hostname())
	if local := h == "localhost" || strings.HasSuffix(h, ".localhost"); u.Scheme != "https" && (u.Scheme != "http" || !local) || net.ParseIP(h) != nil {
		return "", errors.New("the address of CISOTK should look like https://ciso-toolkit.com")
	}
	return strings.TrimPrefix(h, "www."), nil
}

// Verify gives the fingerprint of the key that signed this order on this site.
func (p *Proof) Verify(order []byte, site string) (string, error) {
	name, err := SiteName(site)
	if err != nil {
		return "", err
	}
	if len(p.Client) > 4096 || len(p.Auth) > 4096 || len(p.Sig) > 1024 {
		return "", errors.New("the signature can't be read")
	}
	var c struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}
	if err := json.Unmarshal(p.Client, &c); err != nil {
		return "", errors.New("the signature can't be read")
	}
	if c.Type != "webauthn.get" || c.CrossOrigin {
		return "", errors.New("this signature was made for something else")
	}
	if subtle.ConstantTimeCompare([]byte(c.Challenge), []byte(Challenge(order))) != 1 {
		return "", errors.New("this signature is for another order")
	}
	if www := strings.Replace(site, "://", "://www.", 1); c.Origin != site && (c.Origin != www || strings.HasPrefix(site, "http:")) {
		return "", errors.New("this signature was made on another site")
	}
	host := sha256.Sum256([]byte(name))
	if len(p.Auth) < 37 || subtle.ConstantTimeCompare(p.Auth[:32], host[:]) != 1 {
		return "", errors.New("this signature was made on another site")
	}
	const present, verified = 1, 4
	if p.Auth[32]&(present|verified) != present|verified {
		return "", errors.New("the person wasn't checked with a fingerprint, a face or a PIN")
	}
	k, err := ReadKey(p.Key)
	if err != nil {
		return "", err
	}
	client := sha256.Sum256(p.Client)
	signed := append(append([]byte{}, p.Auth...), client[:]...)
	sum := sha256.Sum256(signed)
	ok := false
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(k, sum[:], p.Sig)
	case ed25519.PublicKey:
		ok = len(p.Sig) == ed25519.SignatureSize && ed25519.Verify(k, signed, p.Sig)
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(k, crypto.SHA256, sum[:], p.Sig) == nil
	}
	if !ok {
		return "", errors.New("the signature is wrong")
	}
	return Fingerprint(p.Key), nil
}
