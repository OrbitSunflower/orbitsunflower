package orbit

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeResolver answers from a fixed set of records and, like a resolver on a
// hostile path, slips an unrelated record into every answer.
func fakeResolver(t *testing.T, records map[string][]dns.RR) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc}
	srv.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		m.Answer = append(m.Answer, records[q.Name]...)
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "injected.attacker.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP("203.0.113.66"),
		})
		w.WriteMsg(m)
	})
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	time.Sleep(50 * time.Millisecond)
	return pc.LocalAddr().String()
}

// A name behind a DNAME is refused with a clear error, since the synthesised
// CNAME carries no signature.
func TestPrefetchRefusesDNAME(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc}
	srv.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer,
			&dns.DNAME{Hdr: dns.RR_Header{Name: "legacy.example.", Rrtype: dns.TypeDNAME, Class: dns.ClassINET, Ttl: 300}, Target: "new.example."},
			&dns.CNAME{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: "host.new.example."},
		)
		w.WriteMsg(m)
	})
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	time.Sleep(50 * time.Millisecond)

	_, err = Prefetch(pc.LocalAddr().String(), []Question{{Name: "host.legacy.example.", Type: dns.TypeA}}, RootAnchors())
	if err == nil || !strings.Contains(err.Error(), "DNAME") {
		t.Fatalf("a name behind a DNAME was not refused clearly: %v", err)
	}
}

func TestPrefetchDropsForeignNames(t *testing.T) {
	plainA := &dns.A{Hdr: dns.RR_Header{Name: "plain.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.0.2.1")}
	cname := &dns.CNAME{Hdr: dns.RR_Header{Name: "www.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: "real.example."}
	realA := &dns.A{Hdr: dns.RR_Header{Name: "real.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP("192.0.2.2")}
	addr := fakeResolver(t, map[string][]dns.RR{
		"plain.example.": {plainA},
		"www.example.":   {cname, realA},
	})

	for _, c := range []struct {
		name string
		want int // records kept, injected one excluded
	}{
		{"plain.example.", 1},
		{"www.example.", 2}, // the CNAME and the record at its target
	} {
		got, err := Prefetch(addr, []Question{{Name: c.name, Type: dns.TypeA}}, RootAnchors())
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, rr := range got {
			if rr.Header().Name == "injected.attacker.example." {
				t.Fatalf("%s: an unrelated record was kept", c.name)
			}
		}
		if len(got) != c.want {
			t.Fatalf("%s: kept %d records, want %d: %v", c.name, len(got), c.want, got)
		}
	}
}
