package twohophealth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strings"
)

// AdminResponse implements the private gateway monitor's existing AMZ2 HMAC
// protocol. The administrative key never belongs in a device profile.
func AdminResponse(pairID string, key, request []byte, ready bool) ([]byte, error) {
	if !pairPattern.MatchString(pairID) || strings.ReplaceAll(pairID, "-", "") == strings.Repeat("0", 32) || len(key) != 32 {
		return nil, errors.New("invalid administrative health identity")
	}
	if len(request) != 68 || !bytes.Equal(request[:4], []byte("AMZ2")) {
		return nil, errors.New("invalid administrative health request")
	}
	mac := func(kind string, payload []byte) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(pairID + "\x00" + kind))
		h.Write(payload)
		return h.Sum(nil)
	}
	nonce := request[4:36]
	if !hmac.Equal(mac("request", nonce), request[36:]) {
		return nil, errors.New("administrative health authentication failed")
	}
	payload := append([]byte{}, nonce...)
	if ready {
		payload = append(payload, 1)
	} else {
		payload = append(payload, 0)
	}
	response := append([]byte("AMZ2"), payload...)
	return append(response, mac("response", payload)...), nil
}
