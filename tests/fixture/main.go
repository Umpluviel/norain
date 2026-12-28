// A deterministic destination for tests/business.sh, only in its isolated
// "Internet" namespace. Never run in the main server namespace.
package main

import (
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	if os.Getenv("NORAIN_NETNS_FIXTURE") != "yes" {
		log.Fatal("only start via tests/business.sh")
	}
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		h, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprintln(w, h)
	})
	for _, ip := range []string{"11.22.33.44", "11.22.33.45", "11.22.33.46", "11.22.33.47", "2600:ab::44", "119.29.29.29", "2400:3200::1"} {
		go func() {
			srv := http.Server{Addr: net.JoinHostPort(ip, "8000"), ReadHeaderTimeout: 3 * time.Second}
			log.Fatal(srv.ListenAndServe())
		}()
	}
	go serveDNS("8.8.8.8:53")
	serveDNS("11.22.33.44:53")
}
func serveDNS(addr string) {
	c, e := net.ListenPacket("udp4", addr)
	if e != nil {
		log.Fatal(e)
	}
	defer c.Close()
	b := make([]byte, 1500)
	for {
		n, a, e := c.ReadFrom(b)
		if e != nil {
			return
		}
		var q dnsmessage.Message
		if q.Unpack(b[:n]) != nil || len(q.Questions) != 1 {
			continue
		}
		q.Header.Response = true
		q.Header.RecursionAvailable = true
		q.Additionals = nil
		q.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Questions[0].Name, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA, TTL: 120}, Body: &dnsmessage.AResource{A: [4]byte{11, 22, 33, 47}}}}
		resp, e := q.Pack()
		if e == nil {
			_, _ = c.WriteTo(resp, a)
			fmt.Println("DNS", a)
		}
	}
}
