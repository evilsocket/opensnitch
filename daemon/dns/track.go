package dns

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/evilsocket/opensnitch/daemon/core"
	"github.com/evilsocket/opensnitch/daemon/dns/systemd"
	"github.com/evilsocket/opensnitch/daemon/log"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// maximum number of CNAMEs to follow, they may form a loop.
const maxAliases = 16

var (
	// IP -> domain
	responses = make(map[string]string, 0)
	// target of a CNAME -> the domain that points to it
	aliases = make(map[string]string, 0)
	lock    = sync.RWMutex{}

	// this directory exists if systemd-resolved is or was running
	resolvedPath = "/run/systemd/resolve"
	// set once a DNS server on this computer has answered
	localServer atomic.Bool
)

// answer is a record of a DNS response: an address (IP) or the target of a CNAME.
type answer struct {
	name  string
	cname string
	ip    net.IP
}

// TrackAnswers obtains the resolved domains of a DNS query.
// If the packet is UDP DNS, the domain names are added to the list of resolved domains.
func TrackAnswers(packet gopacket.Packet) bool {
	udpLayer := packet.Layer(layers.LayerTypeUDP)
	if udpLayer == nil {
		return false
	}

	udp, ok := udpLayer.(*layers.UDP)
	if ok == false || udp == nil {
		return false
	}
	if udp.SrcPort != 53 {
		return false
	}

	dnsLayer := packet.Layer(layers.LayerTypeDNS)
	if dnsLayer == nil {
		return false
	}

	dnsAns, ok := dnsLayer.(*layers.DNS)
	if ok == false || dnsAns == nil {
		return false
	}

	answers := make([]answer, 0, len(dnsAns.Answers))
	for _, ans := range dnsAns.Answers {
		if ans.Name != nil {
			answers = append(answers, answer{name: string(ans.Name), cname: string(ans.CNAME), ip: ans.IP})
		}
	}
	trackResponse(answers, isDirect(packet))
	if len(dnsAns.Questions) > 0 {
		trackProcessResponse(uint16(udp.DstPort), string(dnsAns.Questions[0].Name), answers)
	}

	return true
}

// isDirect returns false if the response may be for a DNS server on this computer.
// If such a server has a CNAME in its cache, but not the address, it only asks for
// the target. Its answer to the program, or the monitor of systemd-resolved, tells
// the domain that was asked for.
// The packets of a program that asks another server itself look the same.
func isDirect(packet gopacket.Packet) bool {
	if network := packet.NetworkLayer(); network != nil {
		if net.IP(network.NetworkFlow().Src().Raw()).IsLoopback() {
			localServer.Store(true)
			return true
		}
	}
	return !localServer.Load() && !core.Exists(resolvedPath)
}

// TrackResolved adds the domains resolved by systemd-resolved to the list.
func TrackResolved(response *systemd.MonitorResponse) {
	answers := make([]answer, 0, len(response.Answer))
	for i, a := range response.Answer {
		switch a.RR.Key.Type {
		case systemd.DNSTypeCNAME:
			log.Debug("systemd-resolved CNAME >> %s -> %s", a.RR.Name, a.RR.Key.Name)
			answers = append(answers, answer{name: a.RR.Key.Name, cname: a.RR.Name})
		case systemd.DNSTypeA, systemd.DNSTypeAAAA:
			ip := net.IP(a.RR.Address)
			log.Debug("%d systemd-resolved monitor response: %s -> %s", i, a.RR.Key.Name, ip)
			answers = append(answers, answer{name: a.RR.Key.Name, ip: ip})
		default:
			log.Trace("systemd-resolved, excluding answer: %#v", a)
		}
	}
	trackResponse(answers, len(response.CollectedQuestions) == 0)
}

// trackResponse adds the records of a DNS response to the list.
// The IPs are added with the domain that was asked for: if gist.github.com is a
// CNAME of github.com, its IP is added as gist.github.com.
// direct tells if a program asked for the first domain of the response. Then it's
// not the target of a previous CNAME anymore. Otherwise all the connections to
// github.com would be reported as gist.github.com from then on.
func trackResponse(answers []answer, direct bool) {
	lock.Lock()
	defer lock.Unlock()

	if direct {
		for _, ans := range answers {
			delete(aliases, ans.name)
		}
	}
	for _, ans := range answers {
		if ans.cname != "" && ans.cname != ans.name {
			aliases[ans.cname] = ans.name
			log.Debug("New DNS alias: %s -> %s", ans.cname, ans.name)
		}
	}
	for _, ans := range answers {
		if ans.ip != nil {
			track(ans.ip.String(), ans.name)
		}
	}
}

// Track adds a resolved domain to the list.
func Track(resolved string, hostname string) {
	lock.Lock()
	defer lock.Unlock()

	track(resolved, hostname)
}

func track(resolved string, hostname string) {
	hostname = strings.TrimSuffix(hostname, ".")
	if len(resolved) > 3 && resolved[0:4] == "127." {
		return
	}
	if resolved == "::1" || resolved == hostname {
		return
	}
	// hostname might be the target of a CNAME; go back to the first domain
	for i := 0; i < maxAliases; i++ {
		alias, found := aliases[hostname]
		if !found {
			break
		}
		hostname = alias
	}
	// don't replace nas.lan by nas
	if isFullName(responses[resolved], hostname) {
		return
	}
	responses[resolved] = hostname

	log.Debug("New DNS record: %s -> %s", resolved, hostname)
}

// Host returns if a resolved domain is in the list.
func Host(resolved string) (host string, found bool) {
	lock.RLock()
	defer lock.RUnlock()

	host, found = responses[resolved]
	return
}

// HostOr checks if an IP has a domain name already resolved.
// If the domain is in the list it's returned, otherwise the IP will be returned.
func HostOr(ip net.IP, or string) string {
	if host, found := Host(ip.String()); found == true {
		return host
	}
	return or
}
