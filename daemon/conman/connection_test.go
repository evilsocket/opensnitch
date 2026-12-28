package conman

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"github.com/evilsocket/opensnitch/daemon/dns"
	"github.com/evilsocket/opensnitch/daemon/netfilter"
)

// Adding new packets:
// wireshark -> right click -> Copy as HexDump -> create []byte{}

func NewTCPPacket() gopacket.Packet {
	// 47676:192.168.1.100 -> 1.1.1.1:23
	testTCPPacket := []byte{0x4c, 0x6e, 0x6e, 0xd5, 0x79, 0xbf, 0x00, 0x28, 0x9d, 0x43, 0x7f, 0xd7, 0x08, 0x00, 0x45, 0x10,
		0x00, 0x3c, 0x1d, 0x07, 0x40, 0x00, 0x40, 0x06, 0x59, 0x8e, 0xc0, 0xa8, 0x01, 0x6d, 0x01, 0x01,
		0x01, 0x01, 0xba, 0x3c, 0x00, 0x17, 0x47, 0x7e, 0xf3, 0x0b, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x02,
		0xfa, 0xf0, 0x4c, 0x27, 0x00, 0x00, 0x02, 0x04, 0x05, 0xb4, 0x04, 0x02, 0x08, 0x0a, 0x91, 0xfb,
		0xb5, 0xf4, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03, 0x03, 0x0a}
	return gopacket.NewPacket(testTCPPacket, layers.LinkTypeEthernet, gopacket.Default)
}

func NewUDPPacket() gopacket.Packet {
	// 29517:192.168.1.109 -> 1.0.0.1:53
	testUDPPacketDNS := []byte{
		0x4c, 0x6e, 0x6e, 0xd5, 0x79, 0xbf, 0x00, 0x28, 0x9d, 0x43, 0x7f, 0xd7, 0x08, 0x00, 0x45, 0x00,
		0x00, 0x40, 0x54, 0x1a, 0x40, 0x00, 0x3f, 0x11, 0x24, 0x7d, 0xc0, 0xa8, 0x01, 0x6d, 0x01, 0x00,
		0x00, 0x01, 0x73, 0x4d, 0x00, 0x35, 0x00, 0x2c, 0xf1, 0x17, 0x05, 0x51, 0x00, 0x20, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x70, 0x69, 0x04, 0x68, 0x6f, 0x6c, 0x65, 0x00, 0x00,
		0x01, 0x00, 0x01, 0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
	}

	return gopacket.NewPacket(testUDPPacketDNS, layers.LinkTypeEthernet, gopacket.Default)
}

func EstablishConnection(proto, dst string) (net.Conn, error) {
	c, err := net.Dial(proto, dst)
	if err != nil {
		fmt.Println(err)
		return nil, err
	}
	return c, nil
}

func ListenOnPort(proto, port string) (net.Listener, error) {
	l, err := net.Listen(proto, port)
	if err != nil {
		fmt.Println(err)
		return nil, err
	}
	return l, nil
}

func NewPacket(pkt gopacket.Packet) *netfilter.Packet {
	return &netfilter.Packet{
		Packet:          pkt,
		UID:             666,
		NetworkProtocol: netfilter.IPv4,
	}
}

func NewDummyConnection(src, dst net.IP) *Connection {
	return &Connection{
		SrcIP: src,
		DstIP: dst,
	}
}

// Test TCP parseDirection()
func TestParseTCPDirection(t *testing.T) {
	srcIP := net.IP{192, 168, 1, 100}
	dstIP := net.IP{1, 1, 1, 1}
	c := NewDummyConnection(srcIP, dstIP)
	// 47676:192.168.1.100 -> 1.1.1.1:23
	pkt := NewPacket(NewTCPPacket())
	c.Pkt = pkt

	// parseDirection extracts the src and dst port from a network packet.
	if c.parseDirection("") == false {
		t.Error("parseDirection() should not be false")
		t.Fail()
	}
	if c.SrcPort != 47676 {
		t.Error("parseDirection() SrcPort mismatch:", c)
		t.Fail()
	}
	if c.DstPort != 23 {
		t.Error("parseDirection() DstPort mismatch:", c)
		t.Fail()
	}
	if c.Protocol != "tcp" {
		t.Error("parseDirection() Protocol mismatch:", c)
		t.Fail()
	}
}

// Test UDP parseDirection()
func TestParseUDPDirection(t *testing.T) {
	srcIP := net.IP{192, 168, 1, 100}
	dstIP := net.IP{1, 0, 0, 1}
	c := NewDummyConnection(srcIP, dstIP)
	// 29517:192.168.1.109 -> 1.0.0.1:53
	pkt := NewPacket(NewUDPPacket())
	c.Pkt = pkt

	// parseDirection extracts the src and dst port from a network packet.
	if c.parseDirection("") == false {
		t.Error("parseDirection() should not be false")
		t.Fail()
	}
	if c.SrcPort != 29517 {
		t.Error("parseDirection() SrcPort mismatch:", c)
		t.Fail()
	}
	if c.DstPort != 53 {
		t.Error("parseDirection() DstPort mismatch:", c)
		t.Fail()
	}
	if c.Protocol != "udp" {
		t.Error("parseDirection() Protocol mismatch:", c)
		t.Fail()
	}
}

// lookups is used instead of the eBPF map with the names of each process.
type lookups map[string]string

func (l lookups) Lookup(key, value any) error {
	host, found := l[fmt.Sprint(key)]
	if !found {
		return errors.New("not found")
	}
	copy(value.(*[252]byte)[:], host)
	return nil
}

func (l lookups) Put(key, value any) error {
	v := value.(*[252]byte)
	l[fmt.Sprint(key)] = string(v[:bytes.IndexByte(v[:], 0)])
	return nil
}

func udpPacket(t *testing.T, src, dst *net.UDPAddr, payload gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: src.IP, DstIP: dst.IP}
	udp := &layers.UDP{SrcPort: layers.UDPPort(src.Port), DstPort: layers.UDPPort(dst.Port)}
	udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, ip, udp, payload); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.Default)
}

// A connection must get the domain that its own process has asked for.
func TestHostOfProcess(t *testing.T) {
	dns.SetLookups(lookups{})
	defer dns.SetLookups(nil)

	// these addresses don't exist (RFC 5737), and nothing is sent
	server := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 53).To4(), Port: 53}
	dst := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1).To4(), Port: 9}
	open := func(addr *net.UDPAddr) *net.UDPAddr {
		sock, err := net.DialUDP("udp4", nil, addr)
		if err != nil {
			t.Skipf("no network: %s", err)
		}
		t.Cleanup(func() { sock.Close() })
		src := sock.LocalAddr().(*net.UDPAddr)
		src.IP = src.IP.To4()
		return src
	}
	parse := func(src, dst *net.UDPAddr, payload gopacket.SerializableLayer) *Connection {
		t.Helper()
		con, err := NewConnection(&netfilter.Packet{Packet: udpPacket(t, src, dst, payload), UID: 0xffffffff, NetworkProtocol: netfilter.IPv4})
		if err != nil || con == nil || con.Process == nil || con.Process.ID != os.Getpid() {
			t.Fatalf("the process was not found: %v, %v", con, err)
		}
		return con
	}
	question := []layers.DNSQuestion{{Name: []byte("one.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}}

	resolver := open(server)
	if con := parse(resolver, server, &layers.DNS{RD: true, Questions: question}); con.DstHost != "one.example" {
		t.Errorf("query: got %q, expected its question", con.DstHost)
	}
	dns.TrackAnswers(udpPacket(t, server, resolver, &layers.DNS{QR: true, Questions: question, Answers: []layers.DNSResourceRecord{
		{Name: []byte("one.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, IP: dst.IP}}}))
	// another program looks up another name of this IP
	dns.Track(dst.IP.String(), "two.example")

	src := open(dst)
	if con := parse(src, dst, gopacket.Payload("x")); con.DstHost != "one.example" {
		t.Errorf("got %q, expected one.example", con.DstHost)
	}
}
