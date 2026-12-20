//go:build !cli

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// Web Push message encryption (RFC 8291, content coding aes128gcm of RFC
// 8188) and application server identification (VAPID, RFC 8292), written
// here because the framework takes no dependency for it. Standard library
// only: P-256 ECDH, HKDF-SHA-256, AES-128-GCM, ECDSA P-256 with SHA-256.

// webPushRecordSize is the record size named in the aes128gcm header. A
// message is one record, so it only has to be larger than the record.
const webPushRecordSize = 4096

// webPushMaxPlaintext is the largest payload one record of
// webPushRecordSize holds: the record less the 16-byte tag and the padding
// delimiter.
const webPushMaxPlaintext = webPushRecordSize - 16 - 1

var pushB64 = base64.RawURLEncoding

// decodeB64URL reads base64url with or without padding (browsers give
// subscription keys either way).
func decodeB64URL(s string) ([]byte, error) {
	for len(s) > 0 && s[len(s)-1] == '=' {
		s = s[:len(s)-1]
	}
	if b, err := pushB64.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// webPushSubscriptionKeys checks the two keys a browser hands over with a
// subscription and returns them decoded: the user agent's P-256 public key
// (65 bytes, uncompressed, a point on the curve) and its 16-byte
// authentication secret.
func webPushSubscriptionKeys(p256dh, auth string) (*ecdh.PublicKey, []byte, error) {
	point, err := decodeB64URL(p256dh)
	if err != nil || len(point) != 65 || point[0] != 4 {
		return nil, nil, errors.New("keys.p256dh must be a base64url P-256 public key (65 bytes, uncompressed)")
	}
	public, err := ecdh.P256().NewPublicKey(point)
	if err != nil {
		return nil, nil, errors.New("keys.p256dh is not a point on the P-256 curve")
	}
	secret, err := decodeB64URL(auth)
	if err != nil || len(secret) != 16 {
		return nil, nil, errors.New("keys.auth must be a base64url 16-byte secret")
	}
	return public, secret, nil
}

// webPushEncrypt seals plaintext for one subscription and returns the
// request body (the aes128gcm header followed by the one record).
func webPushEncrypt(plaintext []byte, uaPublic *ecdh.PublicKey, authSecret []byte) ([]byte, error) {
	sender, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return webPushEncryptWith(plaintext, uaPublic, authSecret, sender, salt)
}

// webPushEncryptWith is webPushEncrypt with the sender key and salt given
// (the RFC's example fixes both).
func webPushEncryptWith(plaintext []byte, uaPublic *ecdh.PublicKey, authSecret []byte, sender *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if len(plaintext) > webPushMaxPlaintext {
		return nil, fmt.Errorf("push payload is %d bytes; one record holds %d", len(plaintext), webPushMaxPlaintext)
	}
	if len(authSecret) != 16 || len(salt) != 16 {
		return nil, errors.New("push authentication secret and salt are 16 bytes each")
	}
	shared, err := sender.ECDH(uaPublic)
	if err != nil {
		return nil, err
	}
	senderPublic := sender.PublicKey().Bytes()

	// RFC 8291 section 3.4: the input keying material binds both public keys.
	keyInfo := append([]byte("WebPush: info\x00"), uaPublic.Bytes()...)
	keyInfo = append(keyInfo, senderPublic...)
	ikm, err := hkdf.Key(sha256.New, shared, authSecret, string(keyInfo), 32)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// Header: salt, record size, key id length, key id (the sender's public
	// key). Then the record: the payload, the last-record delimiter 0x02.
	body := make([]byte, 0, 16+4+1+len(senderPublic)+len(plaintext)+1+gcm.Overhead())
	body = append(body, salt...)
	body = binary.BigEndian.AppendUint32(body, webPushRecordSize)
	body = append(body, byte(len(senderPublic)))
	body = append(body, senderPublic...)
	record := append(append(make([]byte, 0, len(plaintext)+1), plaintext...), 2)
	return gcm.Seal(body, nonce, record, nil), nil
}

// webPushKeyPair is an app's VAPID identity: the P-256 key its
// subscriptions are bound to (the browser's applicationServerKey).
type webPushKeyPair struct {
	private *ecdsa.PrivateKey
	// publicB64 is the uncompressed public point, base64url: what the
	// browser subscribes with and what the `k` parameter carries.
	publicB64 string
}

// newWebPushKeyPair generates a key and returns it with the base64url
// private scalar to store.
func newWebPushKeyPair() (*webPushKeyPair, string, error) {
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	stored := pushB64.EncodeToString(key.Bytes())
	pair, err := parseWebPushKeyPair(stored)
	return pair, stored, err
}

// parseWebPushKeyPair rebuilds the key from its stored private scalar.
func parseWebPushKeyPair(stored string) (*webPushKeyPair, error) {
	scalar, err := pushB64.DecodeString(stored)
	if err != nil || len(scalar) != 32 {
		return nil, errors.New("stored push key is not a 32-byte P-256 scalar")
	}
	private, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		return nil, fmt.Errorf("stored push key: %w", err)
	}
	public, err := private.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("stored push key: %w", err)
	}
	return &webPushKeyPair{private: private, publicB64: pushB64.EncodeToString(public)}, nil
}

// webPushVAPIDLifetime is how long a signed VAPID token is valid. RFC 8292
// allows at most 24 hours.
const webPushVAPIDLifetime = 12 * time.Hour

// vapidAuthorization is the Authorization header for one request to
// endpoint: a JWT signed with the app's key, good only for that push
// service's origin, and the public key the subscription was made with.
// subject is the contact the push service may use (a mailto: or https: URL).
func (k *webPushKeyPair) vapidAuthorization(endpoint, subject string, now time.Time) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("push endpoint is not a URL")
	}
	header := pushB64.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`))
	claims, err := json.Marshal(map[string]any{
		"aud": u.Scheme + "://" + u.Host,
		"exp": now.Add(webPushVAPIDLifetime).Unix(),
		"sub": subject,
	})
	if err != nil {
		return "", err
	}
	signed := header + "." + pushB64.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, k.private, digest[:])
	if err != nil {
		return "", err
	}
	// JWS wants the two integers as fixed 32-byte values, not DER.
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return "vapid t=" + signed + "." + pushB64.EncodeToString(sig) + ", k=" + k.publicB64, nil
}
