package dns

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// fakeMap is used instead of the eBPF map, which needs root.
type fakeMap map[lookupKey][252]byte

func (m fakeMap) Lookup(key, value any) error {
	v, found := m[*key.(*lookupKey)]
	if !found {
		return os.ErrNotExist
	}
	*value.(*[252]byte) = v
	return nil
}

func (m fakeMap) Put(key, value any) error {
	m[*key.(*lookupKey)] = *value.(*[252]byte)
	return nil
}

func setSearchDomains(t *testing.T, conf string) {
	t.Helper()
	previous, previousName := resolvConf, hostname
	t.Cleanup(func() { resolvConf, hostname = previous, previousName })
	hostname = func() (string, error) { return "pc.home.example", nil }
	resolvConf = filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(resolvConf, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestLookupKey(t *testing.T) {
	ip4 := lookupKey{Pid: 7, IP: [16]uint8{140, 82, 121, 4}}
	for _, ip := range []net.IP{testIP, testIP.To16(), net.ParseIP("::ffff:140.82.121.4")} {
		if key := newLookupKey(7, ip); key != ip4 {
			t.Errorf("%s: got %v, expected %v", ip, key, ip4)
		}
	}
	ip6 := lookupKey{Pid: 7, IP: [16]uint8{0: 0x20, 1: 0x01, 2: 0x0d, 3: 0xb8, 15: 1}}
	if key := newLookupKey(7, net.ParseIP("2001:db8::1")); key != ip6 {
		t.Errorf("got %v, expected %v", key, ip6)
	}
}

func TestIsFullName(t *testing.T) {
	setSearchDomains(t, "# search other.example\nnameserver 127.0.0.53\nsearch lan corp.example.\n")
	for _, test := range []struct {
		full, host string
		expected   bool
	}{
		{"nas.lan", "nas", true},
		{"wiki.dev.corp.example", "wiki.dev", true},
		{"nas.dyn.example", "nas", false},
		{"nas.other.example", "nas", false},
		{"nas.home.example", "nas", false},
		{"nas.lan", "na", false},
		{"nas", "nas", false},
		{"", "nas", false},
		{".lan", "", false},
	} {
		if isFullName(test.full, test.host) != test.expected {
			t.Errorf("isFullName(%q, %q): expected %v", test.full, test.host, test.expected)
		}
	}

	setSearchDomains(t, "search .\n")
	if isFullName("nas.lan", "nas") {
		t.Error("nas.lan was accepted without a search domain")
	}
	setSearchDomains(t, "nameserver 127.0.0.53\n")
	if isFullName("nas.lan", "nas") || !isFullName("nas.home.example", "nas") {
		t.Error("the domain of this computer must be used without a search domain")
	}
	resolvConf += ".missing"
	if isFullName("nas.lan", "nas") || !isFullName("nas.home.example", "nas") {
		t.Error("the domain of this computer must be used without resolv.conf")
	}
}

// The full name must not be replaced by the short one that the eBPF hooks send.
func TestShortName(t *testing.T) {
	setup(t, false)
	setSearchDomains(t, "search lan\n")

	trackPacket(t, upstream, addressRecord("nas.lan", testIP))
	Track(testIP.String(), "nas")
	expectHost(t, testIP, "nas.lan")
	Track(testIP.String(), "other")
	expectHost(t, testIP, "other")
}

func TestTrailingDot(t *testing.T) {
	setup(t, false)

	Track(testIP.String(), testTarget+".")
	expectHost(t, testIP, testTarget)
}

// Each process must get the domain that it looked up, also if they share the IP.
func TestHostOfProcess(t *testing.T) {
	setup(t, false)
	setSearchDomains(t, "search lan\n")
	if _, found := HostOfProcess(1000, testIP); found {
		t.Error("found a domain without the eBPF hooks")
	}

	m := fakeMap{}
	SetLookups(m)
	t.Cleanup(func() { SetLookups(nil) })

	ip6 := net.ParseIP("2001:db8::1")
	// what the hooks do
	hook := func(pid uint32, ip net.IP, host string) {
		t.Helper()
		key := newLookupKey(pid, ip)
		var value [252]byte
		copy(value[:], host)
		if err := m.Put(&key, &value); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(pid int, ip net.IP, expected string) {
		t.Helper()
		if host, found := HostOfProcess(pid, ip); host != expected || found != (expected != "") {
			t.Errorf("process %d, %s: got %q, expected %q", pid, ip, host, expected)
		}
	}

	hook(1000, testIP, testAlias)
	hook(1000, ip6, testAlias)
	hook(1001, testIP, testTarget)
	expect(1000, testIP, testAlias)
	expect(1000, ip6, testAlias)
	expect(1001, testIP, testTarget)
	expect(1001, ip6, "")
	expect(1002, testIP, "")
	expect(-1, testIP, "")

	hook(1003, testIP, "nas")
	expect(1003, testIP, "nas")
	Track(testIP.String(), "nas.lan")
	expect(1003, testIP, "nas.lan")
	hook(1003, testIP, testTarget+".")
	expect(1003, testIP, testTarget)
	hook(1003, net.IPv4(127, 0, 0, 1), "localhost")
	expect(1003, net.IPv4(127, 0, 0, 1), "")

	// The process asks for another domain by itself. CNAMEs of others don't matter.
	TrackQuery(50000, 1000)
	trackPacket(t, upstream, cnameRecord("www.example.com", testTarget), addressRecord(testTarget, testIP))
	trackPacketTo(t, 50000, testTarget, upstream, addressRecord(testTarget, testIP))
	expect(1000, testIP, testTarget)
	expect(1000, ip6, testAlias)
	// a response to another process
	trackPacketTo(t, 50001, "www.example.com", upstream, addressRecord("www.example.com", testIP))
	expect(1000, testIP, testTarget)
	// it asks for a CNAME
	trackPacketTo(t, 50000, testAlias, upstream, cnameRecord(testAlias, testTarget), addressRecord(testTarget, testIP))
	expect(1000, testIP, testAlias)

	// the port is used by an unknown process
	TrackQuery(50000, -1)
	trackPacketTo(t, 50000, "www.example.com", upstream, addressRecord("www.example.com", testIP))
	expect(1000, testIP, testAlias)
}
