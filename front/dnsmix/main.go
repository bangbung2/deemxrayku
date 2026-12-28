// dnsmix: public :53 front for a deemxrayku backend that lives behind
// a private network. Locally answers apex A/AAAA, forwards everything
// under the tunnel domain to the backend over TCP (via SSH -R tunnel
// on localhost), REFUSED otherwise.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

var (
	listenAddr = flag.String("listen", "0.0.0.0:53", "listen addr")
	domain     = flag.String("domain", "", "tunnel domain")
	nsHost     = flag.String("ns", "", "ns host name")
	apexA      = flag.String("apex-a", "", "apex A IP for local answer")
	backend    = flag.String("backend", "127.0.0.1:5353", "backend TCP addr")
	timeout    = flag.Duration("timeout", 10*time.Second, "backend timeout")
	debugLog   = flag.Bool("debug", false, "log every query")
	boostEDNS  = flag.Int("boost-edns", 0, "rewrite forwarded-query EDNS size to boost response size (0=off, default)")
)

func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1
	for {
		if off >= len(msg) {
			return "", 0, fmt.Errorf("name overflow")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, fmt.Errorf("ptr overflow")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if next == -1 {
				next = off + 2
			}
			off = ptr
			continue
		}
		if l&0xC0 != 0 {
			return "", 0, fmt.Errorf("bad label")
		}
		off++
		if off+l > len(msg) {
			return "", 0, fmt.Errorf("label overflow")
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	if next != -1 {
		off = next
	}
	return strings.Join(labels, "."), off, nil
}

type qinfo struct {
	name     string
	qtype    uint16
	qend     int // offset just after question
	ednsSize int // client-advertised UDP size (512 if no OPT)
	optOff   int // offset of OPT CLASS field, -1 = no OPT
}

func parseQuery(msg []byte) (*qinfo, error) {
	if len(msg) < 12 {
		return nil, fmt.Errorf("short")
	}
	q := &qinfo{ednsSize: 512, optOff: -1}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	ns := int(binary.BigEndian.Uint16(msg[8:10]))
	ar := int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		name, noff, err := readName(msg, off)
		if err != nil {
			return nil, err
		}
		off = noff
		if off+4 > len(msg) {
			return nil, fmt.Errorf("q truncated")
		}
		if i == 0 {
			q.name = name
			q.qtype = binary.BigEndian.Uint16(msg[off : off+2])
		}
		off += 4
	}
	q.qend = off
	// walk remaining sections to find OPT (edns udp size)
	total := an + ns + ar
	for i := 0; i < total; i++ {
		_, noff, err := readName(msg, off)
		if err != nil {
			break
		}
		off = noff
		if off+10 > len(msg) {
			break
		}
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		class := binary.BigEndian.Uint16(msg[off+2 : off+4])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		if typ == 41 {
			q.ednsSize = int(class)
			q.optOff = off + 2
		}
		off += 10 + rdlen
		if off > len(msg) {
			break
		}
	}
	return q, nil
}

// enlargeEDNS returns a copy of the query whose OPT advertises `size`
// bytes (added if absent). The backend then answers with larger TXT
// payloads; the (unmodified) response is handed back to the client.
func enlargeEDNS(query []byte, q *qinfo, size int) []byte {
	if size <= 0 {
		return query
	}
	if q.optOff >= 0 && q.optOff+2 <= len(query) {
		out := append([]byte{}, query...)
		binary.BigEndian.PutUint16(out[q.optOff:q.optOff+2], uint16(size))
		return out
	}
	out := append([]byte{}, query...)
	ar := int(binary.BigEndian.Uint16(out[10:12])) + 1
	binary.BigEndian.PutUint16(out[10:12], uint16(ar))
	opt := []byte{0, 0, 41, byte(size >> 8), byte(size), 0, 0, 0, 0, 0, 0}
	return append(out, opt...)
}

var (
	statMu    sync.Mutex
	statCount int64
	statBytes int64
	statMax   int
	statErr   int64
)

func recordResp(n int) {
	statMu.Lock()
	statCount++
	statBytes += int64(n)
	if n > statMax {
		statMax = n
	}
	statMu.Unlock()
}

func recordErr() {
	statMu.Lock()
	statErr++
	statMu.Unlock()
}

func statsLoop() {
	for range time.Tick(60 * time.Second) {
		statMu.Lock()
		c, b, m, e := statCount, statBytes, statMax, statErr
		statCount, statBytes, statMax, statErr = 0, 0, 0, 0
		statMu.Unlock()
		avg := 0
		if c > 0 {
			avg = int(b / c)
		}
		log.Printf("stats60s fwd=%d err=%d respAvg=%d respMax=%d", c, e, avg, m)
	}
}

func isUnder(name, dom string) bool {
	name = strings.ToLower(name)
	dom = strings.ToLower(dom)
	return name == dom || strings.HasSuffix(name, "."+dom)
}

func header(id uint16, qflags uint16, rcode uint16, qd, an, ns, ar uint16) []byte {
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[0:2], id)
	flags := uint16(0x8000) | (qflags & 0x0100) | 0x0080 | rcode // QR + RDcopy + RA
	binary.BigEndian.PutUint16(h[2:4], flags)
	binary.BigEndian.PutUint16(h[4:6], qd)
	binary.BigEndian.PutUint16(h[6:8], an)
	binary.BigEndian.PutUint16(h[8:10], ns)
	binary.BigEndian.PutUint16(h[10:12], ar)
	return h
}

func encodeName(name string) []byte {
	var out []byte
	for _, l := range strings.Split(name, ".") {
		if len(l) == 0 {
			continue
		}
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

func localAnswer(query []byte, q *qinfo) []byte {
	id := binary.BigEndian.Uint16(query[0:2])
	qflags := binary.BigEndian.Uint16(query[2:4])
	name := strings.ToLower(q.name)
	isApex := name == strings.ToLower(*domain) || (*nsHost != "" && name == strings.ToLower(*nsHost))
	if isApex && q.qtype == 1 && *apexA != "" {
		ip := net.ParseIP(*apexA).To4()
		if ip != nil {
			resp := header(id, qflags, 0, 1, 1, 0, 0)
			resp = append(resp, query[12:q.qend]...)
			rr := []byte{0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0x01, 0x2C, 0, 4}
			rr = append(rr, ip...)
			return append(resp, rr...)
		}
	}
	if name == strings.ToLower(*domain) && q.qtype == 2 && *nsHost != "" {
		resp := header(id, qflags, 0, 1, 1, 0, 0)
		resp = append(resp, query[12:q.qend]...)
		rr := []byte{0xC0, 0x0C, 0, 2, 0, 1, 0, 0, 0x01, 0x2C}
		rd := encodeName(strings.ToLower(*nsHost))
		rr = append(rr, byte(len(rd)>>8), byte(len(rd)))
		return append(append(resp, rr...), rd...)
	}
	if *nsHost != "" && name == strings.ToLower(*nsHost) && q.qtype == 2 {
		resp := header(id, qflags, 0, 1, 1, 0, 0)
		resp = append(resp, query[12:q.qend]...)
		rr := []byte{0xC0, 0x0C, 0, 2, 0, 1, 0, 0, 0x01, 0x2C}
		rd := encodeName(strings.ToLower(*nsHost))
		rr = append(rr, byte(len(rd)>>8), byte(len(rd)))
		return append(append(resp, rr...), rd...)
	}
	if name == strings.ToLower(*domain) && q.qtype == 6 && *nsHost != "" {
		resp := header(id, qflags, 0, 1, 1, 0, 0)
		resp = append(resp, query[12:q.qend]...)
		rr := []byte{0xC0, 0x0C, 0, 6, 0, 1, 0, 0, 0x01, 0x2C}
		rd := encodeName(strings.ToLower(*nsHost))
		rd = append(rd, encodeName("hostmaster."+strings.ToLower(*domain))...)
		for _, n := range []uint32{2026122601, 7200, 3600, 1209600, 300} {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], n)
			rd = append(rd, b[:]...)
		}
		rr = append(rr, byte(len(rd)>>8), byte(len(rd)))
		return append(append(resp, rr...), rd...)
	}
	if *nsHost != "" && name == strings.ToLower(*nsHost) && q.qtype == 6 {
		resp := header(id, qflags, 0, 1, 1, 0, 0)
		resp = append(resp, query[12:q.qend]...)
		rr := []byte{0xC0, 0x0C, 0, 6, 0, 1, 0, 0, 0x01, 0x2C}
		rd := encodeName(strings.ToLower(*nsHost))
		rd = append(rd, encodeName("hostmaster."+strings.ToLower(*domain))...)
		for _, n := range []uint32{2026122601, 7200, 3600, 1209600, 300} {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], n)
			rd = append(rd, b[:]...)
		}
		rr = append(rr, byte(len(rd)>>8), byte(len(rd)))
		return append(append(resp, rr...), rd...)
	}
	if isApex && (q.qtype == 28 || q.qtype == 43 || q.qtype == 48) {
		resp := header(id, qflags, 0, 1, 0, 0, 0)
		return append(resp, query[12:q.qend]...)
	}
	return nil
}

func refused(query []byte, q *qinfo) []byte {
	id := binary.BigEndian.Uint16(query[0:2])
	qflags := binary.BigEndian.Uint16(query[2:4])
	resp := header(id, qflags, 5, 1, 0, 0, 0)
	return append(resp, query[12:q.qend]...)
}

var connPool = make(chan net.Conn, 32)

func pooledConn() (net.Conn, error) {
	select {
	case c := <-connPool:
		return c, nil
	default:
	}
	d := net.Dialer{Timeout: *timeout}
	c, err := d.Dial("tcp", *backend)
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	return c, nil
}

func releaseConn(c net.Conn, ok bool) {
	if !ok {
		c.Close()
		return
	}
	select {
	case connPool <- c:
	default:
		c.Close()
	}
}

func forwardTCP(query []byte) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		conn, err := pooledConn()
		if err != nil {
			return nil, err
		}
		resp, err := queryOnce(conn, query)
		if err == nil {
			releaseConn(conn, true)
			return resp, nil
		}
		lastErr = err
		releaseConn(conn, false)
	}
	return nil, lastErr
}

func queryOnce(conn net.Conn, query []byte) ([]byte, error) {
	conn.SetDeadline(time.Now().Add(*timeout))
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(query)))
	if _, err := conn.Write(lb[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lb[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func handle(query []byte, overTCP bool, src string) []byte {
	q, err := parseQuery(query)
	if err != nil {
		return nil
	}
	if *debugLog {
		log.Printf("q src=%s name=%s type=%d tcp=%v len=%d edns=%d", src, q.name, q.qtype, overTCP, len(query), q.ednsSize)
	}
	if ans := localAnswer(query, q); ans != nil {
		if len(ans) >= 4 {
			binary.BigEndian.PutUint16(ans[2:4], binary.BigEndian.Uint16(ans[2:4])|0x0400) // AA
		}
		return ans
	}
	if !isUnder(q.name, *domain) && (*nsHost == "" || !isUnder(q.name, *nsHost)) {
		return refused(query, q)
	}
	fwdQuery := query
	if *boostEDNS > 0 {
		fwdQuery = enlargeEDNS(query, q, *boostEDNS)
	}
	resp, err := forwardTCP(fwdQuery)
	if *debugLog && err == nil {
		rc := 0
		if len(resp) >= 4 {
			rc = int(binary.BigEndian.Uint16(resp[2:4]) & 15)
		}
		log.Printf("fwd name=%s type=%d -> rcode=%d len=%d", q.name, q.qtype, rc, len(resp))
	}
	if err != nil {
		recordErr()
		log.Printf("forward %s err: %v", q.name, err)
		id := binary.BigEndian.Uint16(query[0:2])
		qflags := binary.BigEndian.Uint16(query[2:4])
		r := header(id, qflags, 2, 1, 0, 0, 0) // SERVFAIL
		return append(r, query[12:q.qend]...)
	}
	recordResp(len(resp))
	if len(resp) >= 12 {
		fl := binary.BigEndian.Uint16(resp[2:4])
		if fl&15 == 3 && binary.BigEndian.Uint16(resp[6:8]) == 0 && binary.BigEndian.Uint16(resp[8:10]) == 0 {
			if rq, rerr := parseQuery(resp); rerr == nil {
				zone := *domain
				if *nsHost != "" && isUnder(q.name, *nsHost) {
					zone = *nsHost
				}
				out := append([]byte{}, resp[:rq.qend]...)
				binary.BigEndian.PutUint16(out[8:10], 1)
				binary.BigEndian.PutUint16(out[2:4], binary.BigEndian.Uint16(out[2:4])|0x0400) // AA (we are authority for this zone)
				rd := encodeName(strings.ToLower(*nsHost))
				rd = append(rd, encodeName("hostmaster."+strings.ToLower(*domain))...)
				for _, n := range []uint32{2026122601, 7200, 3600, 1209600, 300} {
					var b [4]byte
					binary.BigEndian.PutUint32(b[:], n)
					rd = append(rd, b[:]...)
				}
				rr := encodeName(strings.ToLower(zone))
				rr = append(rr, 0, 6, 0, 1, 0, 0, 0x01, 0x2C, byte(len(rd)>>8), byte(len(rd)))
				rr = append(rr, rd...)
				out = append(out, rr...)
				out = append(out, resp[rq.qend:]...)
				resp = out
				if *debugLog {
					log.Printf("nxdomain+soa name=%s zone=%s", q.name, zone)
				}
			}
		}
	}
	if *boostEDNS == 0 && !overTCP && len(resp) > q.ednsSize {
		// truncate: header + question, TC=1
		if rq, rerr := parseQuery(resp); rerr == nil {
			out := append([]byte{}, resp[:rq.qend]...)
			flags := binary.BigEndian.Uint16(out[2:4]) | 0x0200
			binary.BigEndian.PutUint16(out[2:4], flags)
			binary.BigEndian.PutUint16(out[6:8], 0)
			binary.BigEndian.PutUint16(out[8:10], 0)
			binary.BigEndian.PutUint16(out[10:12], 0)
			return out
		}
	}
	return resp
}

func serveUDP(conn *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go func(pkt []byte, addr *net.UDPAddr) {
			resp := handle(pkt, false, addr.String())
			if resp != nil {
				conn.WriteToUDP(resp, addr)
			}
		}(pkt, addr)
	}
}

func serveTCP(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			for {
				var lb [2]byte
				if _, err := io.ReadFull(c, lb[:]); err != nil {
					return
				}
				msg := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
				if _, err := io.ReadFull(c, msg); err != nil {
					return
				}
				resp := handle(msg, true, c.RemoteAddr().String())
				if resp == nil {
					return
				}
				binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
				if _, err := c.Write(lb[:]); err != nil {
					return
				}
				if _, err := c.Write(resp); err != nil {
					return
				}
			}
		}(c)
	}
}

func main() {
	flag.Parse()
	if *domain == "" {
		log.Fatal("-domain required")
	}
	ua, err := net.ResolveUDPAddr("udp", *listenAddr)
	if err != nil {
		log.Fatal(err)
	}
	udpConn, err := net.ListenUDP("udp", ua)
	if err != nil {
		log.Fatal(err)
	}
	tcpLn, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("dnsmix listening %s domain=%s backend=%s", *listenAddr, *domain, *backend)
	go statsLoop()
	go serveTCP(tcpLn)
	serveUDP(udpConn)
}
