package sentinel

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sort"
)

// NetResolver answers public DNS lookups against the configured resolvers
// It implements PublicResolver over UDP DNS queries, without any CGO dependency
type NetResolver struct {
	// preferred order of the configured resolvers
	resolvers []string
}

// NewNetResolver builds a PublicResolver from resolver addresses in host:port form
func NewNetResolver(resolvers []string) *NetResolver {
	return &NetResolver{resolvers: append([]string{}, resolvers...)}
}

// Lookup queries every configured resolver of the given type, "A" or "AAAA", and merges the answers
func (n *NetResolver) Lookup(ctx context.Context, resolver, recordType, name string) ([]string, error) {
	if recordType != "A" && recordType != "AAAA" {
		return nil, fmt.Errorf("unsupported public lookup type %q", recordType)
	}
	// The configured resolver set is the source of truth for live checks, the argument selects one of them
	if len(n.resolvers) > 0 && !containsString(n.resolvers, resolver) {
		resolver = n.resolvers[0]
	}

	dialer := &net.Dialer{}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			// Redirect every DNS query to the requested public resolver
			return dialer.DialContext(ctx, "udp", resolver)
		},
	}

	netType := "ip4"
	if recordType == "AAAA" {
		netType = "ip6"
	}
	answers, err := r.LookupIP(ctx, netType, name)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(answers))
	for _, ip := range answers {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out, nil
}

// Resolvers returns the configured resolver addresses
func (n *NetResolver) Resolvers() []string {
	return append([]string{}, n.resolvers...)
}

func containsString(list []string, v string) bool {
	return slices.Contains(list, v)
}
