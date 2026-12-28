package dns

import (
	"bytes"
	"net"
	"os"
	"strings"
	"sync/atomic"
)

// lookupKey is the key of the names looked up by each process.
// Defined in opensnitch-dns.c
type lookupKey struct {
	Pid uint32
	IP  [16]uint8
}

// LookupMap holds the names looked up by each process. It's a map of the eBPF module.
type LookupMap interface {
	Lookup(key, value any) error
	Put(key, value any) error
}

var (
	// nil if the eBPF hooks are not loaded.
	lookups atomic.Pointer[LookupMap]

	// source port of a DNS query -> process
	queries [65536]atomic.Uint32

	resolvConf = "/etc/resolv.conf"
	hostname   = os.Hostname
)

// SetLookups sets the map with the names looked up by each process, or nil.
func SetLookups(m LookupMap) {
	if m == nil {
		lookups.Store(nil)
		return
	}
	lookups.Store(&m)
}

func newLookupKey(pid uint32, ip net.IP) lookupKey {
	key := lookupKey{Pid: pid}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	copy(key.IP[:], ip)
	return key
}

// HostOfProcess returns the domain that the process looked up to obtain the IP.
// There are two sources, the last one wins:
//   - the eBPF hooks. They add the domain before the program gets the IP, so in
//     contrast to Host() it's not late.
//   - the DNS responses to the process, see TrackQuery().
func HostOfProcess(pid int, ip net.IP) (string, bool) {
	m := lookups.Load()
	// as in Track(), local connections have no domain
	if m == nil || pid <= 0 || ip.IsLoopback() {
		return "", false
	}
	key := newLookupKey(uint32(pid), ip)
	var value [252]byte
	if err := (*m).Lookup(&key, &value); err != nil {
		return "", false
	}
	host := string(value[:max(bytes.IndexByte(value[:], 0), 0)])
	host = strings.TrimSuffix(host, ".")
	if full, found := Host(ip.String()); found && isFullName(full, host) {
		host = full
	}
	return host, host != ""
}

// TrackQuery remembers which process has sent a DNS query over UDP. 0 if unknown.
func TrackQuery(port uint, pid int) {
	if port < uint(len(queries)) {
		queries[port].Store(uint32(max(pid, 0)))
	}
}

// trackProcessResponse adds the domain that a process asked for by itself.
// It replaces the one of a previous lookup. If the query comes from a hooked
// function, the hook replaces it again, because the function returns later.
func trackProcessResponse(port uint16, domain string, answers []answer) {
	m, pid := lookups.Load(), queries[port].Load()
	if m == nil || pid == 0 || domain == "" {
		return
	}
	var value [252]byte
	copy(value[:len(value)-1], domain)
	for _, ans := range answers {
		if ans.ip != nil {
			key := newLookupKey(pid, ans.ip)
			(*m).Put(&key, &value)
		}
	}
}

// isFullName returns true if the resolver has added a search domain to the host,
// for example nas.lan if a program looked up nas.
func isFullName(full, host string) bool {
	if host == "" || !strings.HasPrefix(full, host+".") {
		return false
	}
	for _, domain := range searchDomains() {
		if full == host+"."+strings.Trim(domain, ".") {
			return true
		}
	}
	return false
}

func searchDomains() (domains []string) {
	// the default is the domain of this computer
	if name, err := hostname(); err == nil {
		if _, domain, found := strings.Cut(name, "."); found {
			domains = []string{domain}
		}
	}
	conf, err := os.ReadFile(resolvConf)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(conf), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 && (fields[0] == "search" || fields[0] == "domain") {
			domains = fields[1:]
		}
	}
	return
}
