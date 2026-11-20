package twohophealth

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestResolverRequiresBothTransportsAndValidAnswer(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	endpoint := tcp.Addr().String()
	udp, err := net.ListenPacket("udp4", endpoint)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, request *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(request)
		response.Answer = []dns.RR{&dns.NS{
			Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60},
			Ns:  "a.root-servers.net.",
		}}
		_ = w.WriteMsg(response)
	})
	tcpServer := &dns.Server{Listener: tcp, Handler: handler}
	udpServer := &dns.Server{PacketConn: udp, Handler: handler}
	go tcpServer.ActivateAndServe()
	go udpServer.ActivateAndServe()
	defer tcpServer.Shutdown()
	defer udpServer.Shutdown()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if !checkResolver(ctx, netip.MustParseAddrPort(endpoint)) {
		t.Fatal("valid TCP/UDP resolver rejected")
	}
	if err := tcpServer.Shutdown(); err != nil {
		t.Fatal(err)
	}
	if checkResolver(ctx, netip.MustParseAddrPort(endpoint)) {
		t.Fatal("UDP-only resolver marked ready")
	}
	cancelled, stop := context.WithCancel(context.Background())
	stop()
	if checkResolver(cancelled, netip.MustParseAddrPort(endpoint)) {
		t.Fatal("cancelled check marked ready")
	}
}

func TestEgressRejectsInvalidResolvers(t *testing.T) {
	if CheckEgress(context.Background(), []netip.Addr{
		netip.MustParseAddr("::1"), netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("224.0.0.1"),
	}) {
		t.Fatal("invalid resolvers marked ready")
	}
}
