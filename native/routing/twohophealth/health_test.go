package twohophealth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

const testPair = "11223344-5566-7788-9900-aabbccddeeff"

func testSigner(t *testing.T) *Signer {
	t.Helper()
	signer, err := NewSigner(testPair, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x37}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func testRequest(t *testing.T) []byte {
	t.Helper()
	request := make([]byte, RequestSize)
	copy(request, "AMZC")
	if _, err := rand.Read(request[4:]); err != nil {
		t.Fatal(err)
	}
	return request
}

func TestAuthenticationChallengeBindingAndNoOptimisticReadiness(t *testing.T) {
	signer := testSigner(t)
	request := testRequest(t)
	response, err := signer.Response(request, true)
	if err != nil || len(response) != ResponseSize || !Verify(testPair, signer.PublicKey(), request, response) {
		t.Fatal("valid signed readiness rejected", err)
	}
	unready, err := signer.Response(request, false)
	if err != nil || Verify(testPair, signer.PublicKey(), request, unready) {
		t.Fatal("unready exit accepted", err)
	}
	if Verify("11223344-5566-7788-9900-aabbccddeefa", signer.PublicKey(), request, response) ||
		Verify(testPair, signer.PublicKey(), testRequest(t), response) ||
		Verify(testPair, signer.PublicKey(), request, append(response, 0)) {
		t.Fatal("identity, challenge or length binding lost")
	}
	unready[36] = 1
	if Verify(testPair, signer.PublicKey(), request, unready) {
		t.Fatal("readiness byte was not signed")
	}
	for _, invalid := range [][]byte{nil, request[:35], append(append([]byte{}, request...), 0), bytes.Repeat([]byte{1}, 36)} {
		if _, err := signer.Response(invalid, true); err == nil {
			t.Fatal("malformed request accepted")
		}
	}
}

func TestPrivateListenerAndIdentityValidation(t *testing.T) {
	for _, address := range []string{"0.0.0.0:62001", "127.0.0.1:62001", "192.0.2.1:62001",
		"[::]:62001", "10.0.0.1:0", "exit.test:62001"} {
		if listener, err := ListenPrivate(address); err == nil {
			listener.Close()
			t.Fatalf("unsafe listener accepted: %s", address)
		}
	}
	privateKey := ed25519.NewKeyFromSeed(make([]byte, 32))
	for _, pair := range []string{"", "../other", "00000000-0000-0000-0000-000000000000", testPair + "\n"} {
		if _, err := NewSigner(pair, privateKey); err == nil {
			t.Fatal("invalid identity accepted")
		}
	}
	privateKey[63] ^= 1
	if _, err := NewSigner(testPair, privateKey); err == nil {
		t.Fatal("inconsistent key accepted")
	}
}

func TestRealTCPChallengeAndReadinessTransition(t *testing.T) {
	signer := testSigner(t)
	listener, err := net.Listen("tcp4", "127.0.0.1:0") // Unit fixture only.
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var ready atomic.Bool
	finished := make(chan error, 1)
	go func() { finished <- signer.Serve(ctx, listener, ready.Load) }()
	exchange := func() bool {
		t.Helper()
		connection, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer connection.Close()
		connection.SetDeadline(time.Now().Add(time.Second))
		request := testRequest(t)
		if _, err = connection.Write(request); err != nil {
			t.Fatal(err)
		}
		packet := make([]byte, ResponseSize)
		if _, err = io.ReadFull(connection, packet); err != nil {
			t.Fatal(err)
		}
		return Verify(testPair, signer.PublicKey(), request, packet)
	}
	if exchange() {
		t.Fatal("server admitted before its first readiness check")
	}
	ready.Store(true)
	if !exchange() {
		t.Fatal("healthy server did not sign readiness")
	}
	ready.Store(false)
	if exchange() {
		t.Fatal("server admitted after losing readiness")
	}
	cancel()
	select {
	case err = <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not stop")
	}
}
