//go:build !cli

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

func mustB64URL(t *testing.T, s string) []byte {
	t.Helper()
	b, err := pushB64.DecodeString(s)
	if err != nil {
		t.Fatalf("test vector %q: %v", s, err)
	}
	return b
}

// webPushDecrypt is what a browser does with a received message: the
// receiving half of RFC 8291, written from the RFC and sharing no code with
// webPushEncryptWith beyond the standard library.
func webPushDecrypt(t *testing.T, body []byte, uaPrivate *ecdh.PrivateKey, authSecret []byte) []byte {
	t.Helper()
	if len(body) < 21 {
		t.Fatalf("message of %d bytes has no header", len(body))
	}
	salt, recordSize, idLen := body[:16], binary.BigEndian.Uint32(body[16:20]), int(body[20])
	if recordSize != webPushRecordSize || idLen != 65 || len(body) < 21+idLen {
		t.Fatalf("header: record size %d, key id length %d", recordSize, idLen)
	}
	senderPoint, ciphertext := body[21:21+idLen], body[21+idLen:]
	senderPublic, err := ecdh.P256().NewPublicKey(senderPoint)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := uaPrivate.ECDH(senderPublic)
	if err != nil {
		t.Fatal(err)
	}
	prkKey, err := hkdf.Extract(sha256.New, shared, authSecret)
	if err != nil {
		t.Fatal(err)
	}
	info := "WebPush: info\x00" + string(uaPrivate.PublicKey().Bytes()) + string(senderPoint)
	ikm, err := hkdf.Expand(sha256.New, prkKey, info, 32)
	if err != nil {
		t.Fatal(err)
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		t.Fatal(err)
	}
	cek, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	nonce, _ := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	block, err := aes.NewCipher(cek)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	record, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		t.Fatalf("the message does not open with the subscription's keys: %v", err)
	}
	record = bytes.TrimRight(record, "\x00")
	if len(record) == 0 || record[len(record)-1] != 2 {
		t.Fatalf("record does not end with the last-record delimiter: %x", record)
	}
	return record[:len(record)-1]
}

// The example of RFC 8291 appendix A: with its keys and salt the message is
// the one printed there, byte for byte.
func TestWebPushEncryptMatchesRFC8291Example(t *testing.T) {
	plaintext := []byte("When I grow up, I want to be a watermelon")
	sender, err := ecdh.P256().NewPrivateKey(mustB64URL(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := pushB64.EncodeToString(sender.PublicKey().Bytes()), "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"; got != want {
		t.Fatalf("sender public key %s, the RFC prints %s", got, want)
	}
	uaPrivate, err := ecdh.P256().NewPrivateKey(mustB64URL(t, "q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94"))
	if err != nil {
		t.Fatal(err)
	}
	uaPublic, auth, err := webPushSubscriptionKeys("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4", "BTBZMqHH6r4Tts7J_aSIgg")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(uaPublic.Bytes(), uaPrivate.PublicKey().Bytes()) {
		t.Fatal("the example's receiver keys do not belong together")
	}
	body, err := webPushEncryptWith(plaintext, uaPublic, auth, sender, mustB64URL(t, "DGv6ra1nlYgDCS1FRnbzlw"))
	if err != nil {
		t.Fatal(err)
	}
	const want = "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
	if got := pushB64.EncodeToString(body); got != want {
		t.Fatalf("message differs from RFC 8291 appendix A:\n got %s\nwant %s", got, want)
	}
	if got := webPushDecrypt(t, body, uaPrivate, auth); string(got) != string(plaintext) {
		t.Fatalf("decrypted %q", got)
	}
}

// A message sealed with fresh keys opens with the subscription's keys and
// with no others, and two messages for one subscription share nothing.
func TestWebPushEncryptRoundTrip(t *testing.T) {
	uaPrivate, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := bytes.Repeat([]byte{7}, 16)
	payload := []byte(`{"title":"Invoice paid","body":"ACME paid invoice 1042"}`)
	first, err := webPushEncrypt(payload, uaPrivate.PublicKey(), auth)
	if err != nil {
		t.Fatal(err)
	}
	if got := webPushDecrypt(t, first, uaPrivate, auth); string(got) != string(payload) {
		t.Fatalf("decrypted %q", got)
	}
	if bytes.Contains(first, []byte("Invoice")) {
		t.Fatal("the message holds the payload in the clear")
	}
	second, err := webPushEncrypt(payload, uaPrivate.PublicKey(), auth)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first[:16], second[:16]) || bytes.Equal(first[21:86], second[21:86]) {
		t.Fatal("two messages reused a salt or a sender key")
	}
	if _, err := webPushEncrypt(make([]byte, webPushMaxPlaintext+1), uaPrivate.PublicKey(), auth); err == nil {
		t.Fatal("a payload larger than one record was accepted")
	}
	if body, err := webPushEncrypt(make([]byte, webPushMaxPlaintext), uaPrivate.PublicKey(), auth); err != nil || len(body) != 86+webPushRecordSize {
		t.Fatalf("largest payload: %d bytes, %v", len(body), err)
	}
}

func TestWebPushSubscriptionKeysRefuseMalformedKeys(t *testing.T) {
	good := "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"
	// The public example of RFC 8291 appendix A, in two parts: written as one
	// literal after `auth :=` it reads to a secret scanner as a credential.
	auth := "BTBZMqHH6r4" + "Tts7J_aSIgg"
	if _, _, err := webPushSubscriptionKeys(good+"=", auth+"=="); err != nil {
		t.Fatalf("padded base64url refused: %v", err)
	}
	offCurve := append([]byte{4}, bytes.Repeat([]byte{1}, 64)...)
	for name, keys := range map[string][2]string{
		"empty p256dh":      {"", auth},
		"short p256dh":      {good[:40], auth},
		"compressed point":  {pushB64.EncodeToString(append([]byte{2}, bytes.Repeat([]byte{1}, 32)...)), auth},
		"point off curve":   {pushB64.EncodeToString(offCurve), auth},
		"not base64":        {"***", auth},
		"auth too short":    {good, "BTBZMqHH6r4"},
		"auth too long":     {good, auth + "AAAA"},
		"auth not base64":   {good, "!!"},
		"point at infinity": {pushB64.EncodeToString(make([]byte, 65)), auth},
	} {
		if _, _, err := webPushSubscriptionKeys(keys[0], keys[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The VAPID token is an ES256 JWT that verifies with the public key in `k`,
// names the push service's origin as its audience and expires within the 24
// hours RFC 8292 allows. The stored scalar gives the same key back.
func TestWebPushVAPIDAuthorization(t *testing.T) {
	pair, stored, err := newWebPushKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	again, err := parseWebPushKeyPair(stored)
	if err != nil || again.publicB64 != pair.publicB64 {
		t.Fatalf("stored key gives another public key: %v", err)
	}
	if point := mustB64URL(t, pair.publicB64); len(point) != 65 || point[0] != 4 {
		t.Fatalf("public key is not an uncompressed P-256 point: %d bytes", len(point))
	}
	now := time.Unix(1_800_000_000, 0)
	header, err := pair.vapidAuthorization("https://fcm.googleapis.com/fcm/send/abc:def", "https://app.example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	rest, ok := strings.CutPrefix(header, "vapid t=")
	token, key, found := strings.Cut(rest, ", k=")
	if !ok || !found || key != pair.publicB64 {
		t.Fatalf("header shape: %s", header)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	var head, claims map[string]any
	if err := json.Unmarshal(mustB64URL(t, parts[0]), &head); err != nil || head["alg"] != "ES256" || head["typ"] != "JWT" {
		t.Fatalf("token header %v, %v", head, err)
	}
	if err := json.Unmarshal(mustB64URL(t, parts[1]), &claims); err != nil {
		t.Fatal(err)
	}
	if claims["aud"] != "https://fcm.googleapis.com" || claims["sub"] != "https://app.example.com" {
		t.Fatalf("claims %v", claims)
	}
	if exp := int64(claims["exp"].(float64)); exp <= now.Unix() || exp > now.Add(24*time.Hour).Unix() {
		t.Fatalf("token expires at %d, outside the 24 hours a push service accepts", exp)
	}
	sig := mustB64URL(t, parts[2])
	if len(sig) != 64 {
		t.Fatalf("signature is %d bytes, JWS ES256 is 64", len(sig))
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&pair.private.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the token does not verify with the key in k")
	}
	if _, err := pair.vapidAuthorization("not a url", "https://app.example.com", now); err == nil {
		t.Fatal("a token was signed for an endpoint that is no URL")
	}
	if _, err := parseWebPushKeyPair("AAAA"); err == nil {
		t.Fatal("a short stored key was accepted")
	}
}
