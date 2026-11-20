package twohophealth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"testing"
)

func TestAdministrativeAuthenticationAndReadiness(t *testing.T) {
	pair := "11223344-5566-7788-9900-aabbccddeeff"
	key, nonce := bytes.Repeat([]byte{17}, 32), bytes.Repeat([]byte{23}, 32)
	sign := func(kind string, payload []byte) []byte {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(pair + "\x00" + kind))
		mac.Write(payload)
		return mac.Sum(nil)
	}
	request := append(append([]byte("AMZ2"), nonce...), sign("request", nonce)...)
	for _, ready := range []bool{false, true} {
		response, err := AdminResponse(pair, key, request, ready)
		if err != nil || len(response) != 69 || !bytes.Equal(response[4:36], nonce) ||
			(response[36] == 1) != ready || !hmac.Equal(response[37:], sign("response", response[4:37])) {
			t.Fatal("invalid authenticated administrative response")
		}
	}
	for i := range request {
		bad := bytes.Clone(request)
		bad[i] ^= 1
		if _, err := AdminResponse(pair, key, bad, true); err == nil {
			t.Fatal("modified request accepted")
		}
	}
	for _, bad := range [][]byte{nil, request[:67], append(bytes.Clone(request), 0)} {
		if _, err := AdminResponse(pair, key, bad, true); err == nil {
			t.Fatal("invalid frame accepted")
		}
	}
	if _, err := AdminResponse("00000000-0000-0000-0000-000000000000", key, request, true); err == nil {
		t.Fatal("zero identity accepted")
	}
}
