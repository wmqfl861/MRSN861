package firewall

import (
	"fmt"
	"strconv"
	"strings"
)

// linuxRuleset renders the one object the Linux plan adds. iface must have passed
// validOverlayInterface: it is the only input interpolated into the text, and every
// other interpolated value is a normalized CIDR, a port number or the literal tcp/udp.
func linuxRuleset(iface string, cidrs OverlayCIDRs, ports []PortProtocol) string {
	byProto := map[string][]string{}
	var protos []string
	for _, p := range ports {
		if _, seen := byProto[p.Protocol]; !seen {
			protos = append(protos, p.Protocol)
		}
		byProto[p.Protocol] = append(byProto[p.Protocol], strconv.Itoa(int(p.Port)))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table %s {\n", LinuxTable)
	fmt.Fprintf(&b, "  set overlay4 { type ipv4_addr; flags interval; elements = { %s } }\n", strings.Join(cidrs.IPv4, ", "))
	fmt.Fprintf(&b, "  set overlay6 { type ipv6_addr; flags interval; elements = { %s } }\n", strings.Join(cidrs.IPv6, ", "))
	for _, proto := range protos {
		fmt.Fprintf(&b, "  set mgmt_%s { type inet_service; elements = { %s } }\n", proto, strings.Join(byProto[proto], ", "))
	}
	b.WriteString("\n  chain input {\n")
	b.WriteString("    type filter hook input priority -10; policy accept;\n")
	b.WriteString("    ct state established,related accept\n")
	for _, proto := range protos {
		fmt.Fprintf(&b, "    iifname \"%s\" ip saddr @overlay4 %s dport @mgmt_%s accept\n", iface, proto, proto)
		fmt.Fprintf(&b, "    iifname \"%s\" ip6 saddr @overlay6 %s dport @mgmt_%s accept\n", iface, proto, proto)
	}
	for _, proto := range protos {
		fmt.Fprintf(&b, "    %s dport @mgmt_%s drop\n", proto, proto)
	}
	b.WriteString("  }\n}\n")
	return b.String()
}
