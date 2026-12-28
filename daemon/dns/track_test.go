package dns

import (
	"encoding/json"
	"net"
	"path/filepath"
	"testing"

	"github.com/evilsocket/opensnitch/daemon/dns/systemd"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	testTarget = "github.com"
	testAlias  = "gist.github.com"
)

var (
	testIP    = net.IPv4(140, 82, 121, 4).To4()
	upstream  = net.IPv4(9, 9, 9, 9)
	stub      = net.IPv4(127, 0, 0, 53)
	localhost = net.IPv4(127, 0, 0, 1)
)

// setup empties the lists, and sets if systemd-resolved is running.
func setup(t *testing.T, resolved bool) {
	t.Helper()
	lock.Lock()
	defer lock.Unlock()
	responses = make(map[string]string)
	aliases = make(map[string]string)
	localServer.Store(false)

	previous := resolvedPath
	t.Cleanup(func() { resolvedPath = previous })
	resolvedPath = t.TempDir()
	if !resolved {
		resolvedPath = filepath.Join(resolvedPath, "missing")
	}
}

func addressRecord(name string, ip net.IP) layers.DNSResourceRecord {
	recordType := layers.DNSTypeA
	if ip.To4() == nil {
		recordType = layers.DNSTypeAAAA
	}
	return layers.DNSResourceRecord{Name: []byte(name), Type: recordType, Class: layers.DNSClassIN, IP: ip}
}

func cnameRecord(name, target string) layers.DNSResourceRecord {
	return layers.DNSResourceRecord{Name: []byte(name), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, CNAME: []byte(target)}
}

// trackPacket passes the records to TrackAnswers(), as an UDP packet from a DNS server.
func trackPacket(t *testing.T, server net.IP, records ...layers.DNSResourceRecord) {
	t.Helper()
	trackPacketTo(t, 40000, "", server, records...)
}

// trackPacketTo does the same for a response to the given port, with the question.
func trackPacketTo(t *testing.T, port layers.UDPPort, question string, server net.IP, records ...layers.DNSResourceRecord) {
	t.Helper()
	response := &layers.DNS{QR: true, Answers: records}
	if question != "" {
		response.Questions = []layers.DNSQuestion{{Name: []byte(question), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}
	}
	ipLayer := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: server, DstIP: net.IPv4(192, 168, 1, 2)}
	udp := &layers.UDP{SrcPort: 53, DstPort: port}
	if err := udp.SetNetworkLayerForChecksum(ipLayer); err != nil {
		t.Fatal(err)
	}
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ipLayer, udp, response); err != nil {
		t.Fatal(err)
	}
	if !TrackAnswers(gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)) {
		t.Fatal("TrackAnswers() didn't accept the DNS response")
	}
}

// trackMessage passes a message of the systemd-resolved monitor to TrackResolved().
func trackMessage(t *testing.T, message string) {
	t.Helper()
	response := &systemd.MonitorResponse{}
	if err := json.Unmarshal([]byte(message), response); err != nil {
		t.Fatal(err)
	}
	TrackResolved(response)
}

func expectHost(t *testing.T, ip net.IP, expected string) {
	t.Helper()
	if host := HostOr(ip, ""); host != expected {
		t.Errorf("HostOr(%s): got %q, expected %q", ip, host, expected)
	}
}

// The target of a CNAME must get its own name back when it's resolved directly.
func TestTargetAfterAlias(t *testing.T) {
	setup(t, false)

	trackPacket(t, upstream, addressRecord(testTarget, testIP))
	expectHost(t, testIP, testTarget)
	trackPacket(t, upstream, cnameRecord(testAlias, testTarget), addressRecord(testTarget, testIP))
	expectHost(t, testIP, testAlias)
	trackPacket(t, upstream, addressRecord(testTarget, testIP))
	expectHost(t, testIP, testTarget)
	// eBPF hook of getaddrinfo()
	Track(testIP.String(), testTarget)
	expectHost(t, testIP, testTarget)
}

// Same as above, for a program that asks the local server of systemd-resolved.
func TestTargetAfterAliasFromStub(t *testing.T) {
	setup(t, true)

	trackPacket(t, stub, cnameRecord(testAlias, testTarget), addressRecord(testTarget, testIP))
	expectHost(t, testIP, testAlias)
	trackPacket(t, stub, addressRecord(testTarget, testIP))
	expectHost(t, testIP, testTarget)
}

// Another address of the target must not get the name of the alias, nor the other way round.
func TestOtherAddressOfTarget(t *testing.T) {
	setup(t, false)

	other := net.IPv4(140, 82, 121, 3).To4()
	trackPacket(t, upstream, cnameRecord(testAlias, testTarget), addressRecord(testTarget, testIP))
	trackPacket(t, upstream, addressRecord(testTarget, other))
	expectHost(t, testIP, testAlias)
	expectHost(t, other, testTarget)
}

// If systemd-resolved has the CNAME in its cache, it only asks for the target.
// This packet must not change the name, only the monitor knows what was asked for.
func TestResolvedAsksForTarget(t *testing.T) {
	const (
		cnameOnly = `{"state":"success","question":[{"class":1,"type":1,"name":"gist.github.com"}],
			"answer":[{"rr":{"key":{"class":1,"type":5,"name":"gist.github.com"},"name":"github.com"}}]}`
		separately = `{"state":"success","question":[{"class":1,"type":1,"name":"github.com"}],
			"collectedQuestions":[{"class":1,"type":1,"name":"gist.github.com"}],
			"answer":[{"rr":{"key":{"class":1,"type":1,"name":"github.com"},"address":[140,82,121,4]}}]}`
		directly = `{"state":"success","question":[{"class":1,"type":1,"name":"github.com"}],
			"answer":[{"rr":{"key":{"class":1,"type":1,"name":"github.com"},"address":[140,82,121,4]}}]}`
	)
	setup(t, true)

	for i := 0; i < 2; i++ {
		trackMessage(t, cnameOnly)
		trackPacket(t, upstream, addressRecord(testTarget, testIP))
		expectHost(t, testIP, testAlias)
		trackMessage(t, separately)
		expectHost(t, testIP, testAlias)

		trackPacket(t, upstream, addressRecord(testTarget, testIP))
		trackMessage(t, directly)
		expectHost(t, testIP, testTarget)
	}
}

// Other DNS servers on this computer ask for the target as well, e.g. to renew their
// cache after they have answered.
func TestLocalServerAsksForTarget(t *testing.T) {
	setup(t, false)

	trackPacket(t, localhost, cnameRecord(testAlias, testTarget), addressRecord(testTarget, testIP))
	trackPacket(t, upstream, addressRecord(testTarget, testIP))
	expectHost(t, testIP, testAlias)
	trackPacket(t, localhost, addressRecord(testTarget, testIP))
	expectHost(t, testIP, testTarget)
}

// The eBPF hook of gethostbyname() sends the target and the aliases, in any order.
func TestGethostbyname(t *testing.T) {
	names := []string{"www.example.com", "www.example.net", "cdn.example.org"}
	for _, last := range names {
		setup(t, false)
		trackPacket(t, upstream, cnameRecord(names[0], names[1]), cnameRecord(names[1], names[2]), addressRecord(names[2], testIP))
		Track(testIP.String(), last)
		expectHost(t, testIP, names[0])
	}
}

// All the addresses get the domain that was asked for, in any order of the records.
func TestChain(t *testing.T) {
	ip6 := net.ParseIP("2001:db8::1")
	records := []layers.DNSResourceRecord{
		cnameRecord("www.example.com", "www.example.net"),
		cnameRecord("www.example.net", "cdn.example.org"),
		addressRecord("cdn.example.org", testIP),
		addressRecord("cdn.example.org", ip6),
	}
	for _, order := range [][]int{{0, 1, 2, 3}, {3, 2, 1, 0}, {2, 0, 3, 1}} {
		setup(t, false)
		sorted := []layers.DNSResourceRecord{}
		for _, i := range order {
			sorted = append(sorted, records[i])
		}
		trackPacket(t, upstream, sorted...)
		expectHost(t, testIP, "www.example.com")
		expectHost(t, ip6, "www.example.com")
	}
}

// A lookup of a domain in the middle of a chain removes only the CNAME that points to it.
func TestPartOfChain(t *testing.T) {
	setup(t, false)

	top, middle, last := "www.example.com", "www.example.net", "cdn.example.org"
	trackPacket(t, upstream, cnameRecord(top, middle), cnameRecord(middle, last), addressRecord(last, testIP))
	expectHost(t, testIP, top)
	trackPacket(t, upstream, addressRecord(last, testIP), cnameRecord(middle, last))
	expectHost(t, testIP, middle)
	trackPacket(t, upstream, addressRecord(last, testIP))
	expectHost(t, testIP, last)
}

// CNAMEs that point to each other must not block the daemon.
func TestLoop(t *testing.T) {
	setup(t, false)

	trackPacket(t, upstream, cnameRecord("a.example.com", "b.example.com"), cnameRecord("b.example.com", "a.example.com"), addressRecord("a.example.com", testIP))
	if _, found := Host(testIP.String()); !found {
		t.Error("the address was not added")
	}
}

func TestUnknownAddress(t *testing.T) {
	setup(t, false)

	if host := HostOr(testIP, "fallback"); host != "fallback" {
		t.Errorf("got %q, expected the fallback", host)
	}
}
