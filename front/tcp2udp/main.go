// tcp2udp: DNS-over-TCP listener relaying framed queries to a local
// UDP DNS server over a persistent UDP socket per TCP connection.
package main

import (
	"encoding/binary"
	"io"
	"log"
	"net"
	"os"
	"time"
)

func handle(c net.Conn, target string) {
	defer c.Close()
	ua, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		log.Printf("resolve %s: %v", target, err)
		return
	}
	uc, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		log.Printf("dial udp: %v", err)
		return
	}
	defer uc.Close()
	if tc, ok := c.(*net.TCPConn); ok {
		tc.SetNoDelay(true)
	}
	buf := make([]byte, 65535)
	for {
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		q := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		uc.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := uc.Write(q); err != nil {
			log.Printf("udp write: %v", err)
			return
		}
		n, err := uc.Read(buf)
		if err != nil {
			log.Printf("udp read: %v", err)
			return
		}
		binary.BigEndian.PutUint16(lb[:], uint16(n))
		if _, err := c.Write(lb[:]); err != nil {
			return
		}
		if _, err := c.Write(buf[:n]); err != nil {
			return
		}
	}
}

func main() {
	addr, target := "127.0.0.1:5355", "127.0.0.1:53"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	if len(os.Args) > 2 {
		target = os.Args[2]
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("tcp2udp %s -> udp %s", addr, target)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go handle(c, target)
	}
}
