package twohophealth

import (
	"context"
	"net/netip"
	"time"

	"github.com/miekg/dns"
)

// CheckEgress checks UDP and TCP connectivity to one of the configured exit DNS
// resolvers. Root NS queries reveal no user destination. It is bounded readiness
// evidence, not a claim that every Internet destination is reachable.
func CheckEgress(ctx context.Context, resolvers []netip.Addr) bool {
	for _, resolver := range resolvers {
		if !resolver.Is4() || resolver.IsUnspecified() || resolver.IsMulticast() {
			continue
		}
		if checkResolver(ctx, netip.AddrPortFrom(resolver, 53)) {
			return true
		}
	}
	return false
}

func checkResolver(ctx context.Context, resolver netip.AddrPort) bool {
	for _, network := range []string{"udp", "tcp"} {
		query := new(dns.Msg)
		query.SetQuestion(".", dns.TypeNS)
		client := dns.Client{Net: network, Timeout: time.Second}
		response, _, err := client.ExchangeContext(ctx, query, resolver.String())
		if err != nil || response == nil || response.Id != query.Id || !response.Response ||
			response.Opcode != dns.OpcodeQuery || response.Rcode != dns.RcodeSuccess || response.Truncated ||
			len(response.Question) != 1 || response.Question[0] != query.Question[0] {
			return false
		}
		found := false
		for _, answer := range response.Answer {
			if record, ok := answer.(*dns.NS); ok && record.Hdr.Name == "." && record.Hdr.Class == dns.ClassINET {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}
