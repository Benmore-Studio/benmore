//go:build !cli

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// presignOperation is the request's operation as the broker executes it.
func presignOperation(req presignReq) string {
	op := strings.ToLower(strings.TrimSpace(req.Operation))
	if op == "" {
		return "put"
	}
	return op
}

// presignInstanceMAC binds a proof to the instance, the time and what the
// request does. The key is domain-separated so the MAC is never valid for
// another use of the server secret (CSRF, router signatures, handoffs).
func presignInstanceMAC(secret string, req presignReq) string {
	km := hmac.New(sha256.New, []byte(secret))
	km.Write([]byte("benmore-presign-instance-v1-key"))
	m := hmac.New(sha256.New, km.Sum(nil))
	for _, part := range []string{
		strconv.FormatInt(req.Time, 10), req.Instance, presignOperation(req), req.Path,
		strconv.FormatInt(req.ExpiresIn, 10),
	} {
		// Length-prefix each field so none can borrow bytes from the next.
		m.Write([]byte(strconv.Itoa(len(part)) + ":" + part + "\n"))
	}
	return hex.EncodeToString(m.Sum(nil))
}

// attachPresignInstanceProof signs req as instance with this process's own
// server secret. A process without a stable secret (or an unknown instance)
// sends no proof; the broker decides what a request without one may do.
func attachPresignInstanceProof(req *presignReq, instance string, now time.Time) {
	req.Instance, req.Time, req.Proof = "", 0, ""
	if instance == "" || len(serverSecret) < routerSigMinSecret {
		return
	}
	req.Instance = instance
	req.Time = now.Unix()
	req.Proof = presignInstanceMAC(serverSecret, *req)
}
