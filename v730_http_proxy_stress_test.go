package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func testProxy730(t *testing.T, dial publicDialFunc) *HTTPProxy {
	t.Helper()
	policy, _ := compilePolicy(DefaultRoutingSettings())
	p, e := startHTTPProxy(0, "127.0.0.1:1080", nil, policy, dial)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { stopProxy730(t, p) })
	return p
}
func stopProxy730(t *testing.T, p *HTTPProxy) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if e := p.Stop(ctx); e != nil {
		t.Error(e)
	}
}
func exchange730(p *HTTPProxy, request string) (string, error) {
	c, e := net.DialTimeout("tcp", p.ln.Addr().String(), 5*time.Second)
	if e != nil {
		return "", e
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, e = io.WriteString(c, request); e != nil {
		return "", e
	}
	_ = c.(*net.TCPConn).CloseWrite()
	raw, e := io.ReadAll(c)
	return string(raw), e
}
func connect730(target string) string {
	return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
}
func TestV730_HTTP_Rejections(t *testing.T) {
	p := testProxy730(t, func(_ context.Context, _, addr string) (net.Conn, error) {
		if addr == "slow.ir:80" {
			return nil, context.DeadlineExceeded
		}
		return nil, errors.New("offline")
	})
	for req, want := range map[string]int{
		"BAD\r\n\r\n": 400, connect730("no.port"): 400, connect730("example.org:0"): 400,
		connect730("localhost.:443"): 403, connect730("[::1]:443"): 403, connect730("[::ffff:127.1.2.3]:443"): 403,
		connect730("127.0.0.1:8080"): 403, connect730("example.org:1081"): 403, connect730("example.org:443"): 502,
		"GET http://slow.ir/ HTTP/1.1\r\nHost: slow.ir\r\n\r\n":                                              504,
		"GET /origin HTTP/1.1\r\nHost: test\r\n\r\n":                                                         400,
		"GET http://test/ HTTP/1.1\r\nHost: test\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n": 400,
		"CONNECT example.org:443 HTTP/1.1\r\nHost: foo\r\nTransfer-Encoding: chunked\r\n\r\n":                400,
		"CONNECT example.org:443 HTTP/1.1\r\nHost: foo\r\nContent-Length: 1\r\n\r\n":                         400,
		"GET http://test/ HTTP/1.1\r\nX: " + strings.Repeat("z", maxHeaderBytes) + "\r\n\r\n":                431,
	} {
		got, _ := exchange730(p, req)
		if !strings.HasPrefix(got, fmt.Sprintf("HTTP/1.1 %d ", want)) {
			t.Errorf("request %.35q want %d got %q", req, want, got)
		}
	}
}
func TestV730_HTTP_SaturationPanicAndDrain(t *testing.T) {
	p := testProxy730(t, func(context.Context, string, string) (net.Conn, error) { panic("synthetic") })
	for range cap(p.slots) {
		p.slots <- struct{}{}
	}
	got, err := exchange730(p, connect730("example.org:443"))
	if err != nil || !strings.Contains(got, "503") {
		t.Fatalf("expected overload: got=%q err=%v", got, err)
	}
	for range cap(p.slots) {
		<-p.slots
	}
	_, _ = exchange730(p, connect730("example.org:443"))
	if !p.failed.Load() {
		t.Fatal("panic not contained")
	}
	c, e := net.Dial("tcp", p.ln.Addr().String())
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	waitUntil(t, time.Second, "pending reader", func() bool { return p.activeConns.Load() == 1 })
	stopProxy730(t, p)
	if len(p.sockets) != 0 || p.activeConns.Load() != 0 {
		t.Fatal("sockets leaked")
	}
}

func readSOCKS730(conn net.Conn) (string, byte, error) {
	var h [260]byte
	if _, e := io.ReadFull(conn, h[:3]); e != nil || string(h[:3]) != "\x05\x01\x00" {
		return "", 0, errors.New("greeting")
	}
	if _, e := conn.Write([]byte{5, 0}); e != nil {
		return "", 0, e
	}
	if _, e := io.ReadFull(conn, h[:4]); e != nil || string(h[:3]) != "\x05\x01\x00" {
		return "", 0, errors.New("request")
	}
	typ := h[3]
	count := 4
	switch typ {
	case 3:
		if _, e := io.ReadFull(conn, h[:1]); e != nil {
			return "", 0, e
		}
		count = int(h[0])
	case 4:
		count = 16
	case 1:
	default:
		return "", 0, errors.New("type")
	}
	_, e := io.ReadFull(conn, h[:count+2])
	return string(h[:count]), typ, e
}
func TestV730_HTTP_ATYPAndReplyGate(t *testing.T) {
	for _, test := range []struct {
		host  string
		typ   byte
		reply []byte
		ok    bool
	}{
		{"93.184.216.34:443", 1, []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}, true},
		{"[2001:db8::1]:443", 4, append([]byte{5, 0, 0, 4}, make([]byte, 18)...), true},
		{"example.org:443", 3, []byte{5, 0, 0, 3, 1, 'x', 0, 0}, true},
		{"example.org:443", 3, []byte{5, 5, 0, 1}, false},
		{"example.org:443", 3, []byte{5, 0, 1, 1}, false},
		{"example.org:443", 3, []byte{5, 0, 0, 9}, false},
	} {
		a, b := net.Pipe()
		p := testProxy730(t, func(context.Context, string, string) (net.Conn, error) { return a, nil })
		c, e := net.Dial("tcp", p.ln.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		_ = b.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, connect730(test.host))
		name, typ, e := readSOCKS730(b)
		if e != nil || typ != test.typ || typ == 3 && name != "example.org" {
			t.Fatal("unexpected target", e)
		}
		_ = c.SetReadDeadline(time.Now().Add(15 * time.Millisecond))
		if _, e = c.Read(make([]byte, 1)); !isTimeout(e) {
			t.Fatal("premature acknowledgment")
		}
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		b.Write(test.reply)
		line, e := bufio.NewReader(c).ReadString('\n')
		if e != nil || test.ok != strings.Contains(line, "200 ") || !test.ok && !strings.Contains(line, "502 ") {
			t.Fatal("unexpected reply", line, e)
		}
		c.Close()
		b.Close()
		stopProxy730(t, p)
	}
}
func TestV730_HTTP_Stress200(t *testing.T) {
	runtime.GC()
	base := runtime.NumGoroutine()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var workers sync.WaitGroup
	dial := func(ctx context.Context, network, dst string) (net.Conn, error) {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			return nil, e
		}
		defer l.Close()
		time.Sleep(12 * time.Millisecond) // 1:100 scaled mobile SYN delay
		a, e := (&net.Dialer{}).DialContext(ctx, network, l.Addr().String())
		if e != nil {
			return nil, e
		}
		b, e := l.Accept()
		if e != nil {
			a.Close()
			return nil, e
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer b.Close()
			_ = b.SetDeadline(time.Now().Add(12 * time.Second))
			isPlain := dst == "shop.ir:80"
			if dst == "127.0.0.1:1080" {
				host, typ, e := readSOCKS730(b)
				if e != nil || typ != 3 {
					t.Error("domain not preserved")
					return
				}
				switch host {
				case "www.example.org":
					isPlain = true
				case "echo.example.org":
				case "drop.example.org":
					return
				default:
					t.Error("unexpected domain")
					return
				}
				b.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
			} else if dst != "shop.ir:80" && dst != "echo.ir:443" {
				t.Error("unexpected direct route")
				return
			}
			if isPlain {
				req, e := http.ReadRequest(bufio.NewReader(b))
				if e != nil {
					t.Error(e)
					return
				}
				body, e := io.ReadAll(req.Body)
				req.Body.Close()
				if e != nil || req.RequestURI != "/pay?q=1" || string(body) != "data" || req.Header.Get("X-Hop")+req.Header.Get("Proxy-Authorization")+req.Header.Get("Proxy-Connection")+req.Header.Get("Keep-Alive")+req.Header.Get("Te") != "" {
					t.Error("origin framing")
					return
				}
				io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
			} else {
				body, e := io.ReadAll(b)
				if e != nil || string(body) != "tail" {
					t.Error("half-close or tail", e)
					return
				}
				b.Write(body)
			}
		}()
		return a, nil
	}
	p := testProxy730(t, dial)
	var clients sync.WaitGroup
	start := make(chan struct{})
	for i := range 200 {
		clients.Add(1)
		go func() {
			defer clients.Done()
			<-start
			var req string
			want := "tail"
			status := "200"
			switch i % 5 {
			case 0:
				req = connect730("echo.example.org:443") + "tail"
			case 1:
				req = connect730("echo.ir:443") + "tail"
			case 2, 3:
				host := "www.example.org"
				if i%5 == 3 {
					host = "shop.ir"
				}
				req = "POST http://" + host + "/pay?q=1 HTTP/1.1\r\nHost: " + host + "\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: example\r\nConnection: X-Hop\r\nX-Hop: omit\r\nKeep-Alive: 1\r\nTE: trailers\r\nContent-Length: 4\r\n\r\ndata"
				want = "done"
			default:
				req = connect730("drop.example.org:443")
				status = "502"
				want = ""
			}
			raw, e := exchange730(p, req)
			if e != nil || !strings.HasPrefix(raw, "HTTP/1.1 "+status) || !strings.HasSuffix(raw, want) {
				t.Errorf("flow %d response %.64q error %v", i, raw, e)
			}
			if i%8 == 0 {
				raw, _ = exchange730(p, strings.Repeat("!", i+1)+"\r\n\r\n")
				if !strings.Contains(raw, "400") {
					t.Error("malformed input")
				}
			}
		}()
	}
	close(start)
	clients.Wait()
	stopProxy730(t, p)
	workers.Wait()
	runtime.GC()
	runtime.ReadMemStats(&after)
	delta := runtime.NumGoroutine() - base
	heap := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	t.Logf("streams=200 malformed=25 direct=%d tunneled=%d goroutine_delta=%d retained_heap_delta=%d panics=%t", p.directFlows.Load(), p.tunneledFlows.Load(), delta, heap, p.failed.Load())
	if delta > 2 || heap > 64<<20 || p.failed.Load() || p.directFlows.Load() != 80 || p.tunneledFlows.Load() != 80 || len(p.sockets) != 0 {
		t.Fatal("drain or flow mismatch")
	}
}
