package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var httpBuffers = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func touchHTTP(a, b net.Conn) {
	deadline := time.Now().Add(180 * time.Second)
	_ = a.SetDeadline(deadline)
	_ = b.SetDeadline(deadline)
}

type activeRead struct {
	io.Reader
	a, b net.Conn
}

func (r activeRead) Read(buf []byte) (int, error) {
	n, e := r.Reader.Read(buf)
	if n > 0 {
		touchHTTP(r.a, r.b)
	}
	return n, e
}
func (p *HTTPProxy) tunnel(client, origin net.Conn, fromClient, fromOrigin io.Reader) {
	done := make(chan struct{}, 2)
	pipe := func(dst, src net.Conn, from io.Reader) {
		defer func() {
			if recover() != nil {
				p.fault(ProxyHealthFaultListener, "listener_fault")
				dst.Close()
				src.Close()
			}
			done <- struct{}{}
		}()
		buf := httpBuffers.Get().(*[]byte)
		defer httpBuffers.Put(buf)
		_, err := io.CopyBuffer(struct{ io.Writer }{dst}, activeRead{from, src, dst}, *buf)
		if err != nil {
			dst.Close()
			src.Close()
			return
		}
		if half, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go pipe(origin, client, fromClient)
	go pipe(client, origin, fromOrigin)
	<-done
	<-done
}
func stripHop(h http.Header) bool {
	websocket := false
	for _, v := range append(h.Values("Connection"), h.Values("Proxy-Connection")...) {
		for _, s := range strings.Split(v, ",") {
			key := strings.TrimSpace(s)
			if strings.EqualFold(key, "upgrade") && strings.EqualFold(h.Get("Upgrade"), "websocket") {
				websocket = true
			}
			if !strings.EqualFold(key, "upgrade") {
				h.Del(key)
			}
		}
	}
	for _, k := range []string{"Connection", "Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Keep-Alive", "Te", "Trailer", "Upgrade", "Transfer-Encoding"} {
		h.Del(k)
	}
	if websocket {
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", "websocket")
	}
	return websocket
}

// Forward one request per socket so another origin cannot inherit a routing decision.
func (p *HTTPProxy) forward(client, origin net.Conn, r *http.Request, br *bufio.Reader) {
	upgrade := stripHop(r.Header)
	if strings.EqualFold(r.Header.Get("Expect"), "100-continue") {
		_, _ = io.WriteString(client, "HTTP/1.1 100 Continue\r\n\r\n")
		r.Header.Del("Expect")
	}
	r.RequestURI = ""
	r.Host = r.URL.Host
	r.URL.Scheme = ""
	r.URL.Host = ""
	r.Trailer = nil
	r.Close = !upgrade
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = struct {
			io.Reader
			io.Closer
		}{activeRead{r.Body, client, origin}, r.Body}
	}
	if err := r.Write(origin); err != nil {
		proxyError(client, 502)
		return
	}
	if !upgrade {
		if half, ok := origin.(interface{ CloseWrite() error }); ok {
			_ = half.CloseWrite()
		}
	}
	response := bufio.NewReader(activeRead{origin, origin, client})
	for {
		resp, err := http.ReadResponse(response, r)
		if err != nil {
			if isTimeout(err) {
				proxyError(client, 504)
			} else {
				proxyError(client, 502)
			}
			return
		}
		upgraded := stripHop(resp.Header)
		if resp.StatusCode == 101 {
			if !upgrade || !upgraded {
				proxyError(client, 502)
				return
			}
			if _, err = io.WriteString(client, "HTTP/1.1 101 Switching Protocols\r\n"); err != nil {
				return
			}
			if resp.Header.Write(client) != nil {
				return
			}
			if _, err = io.WriteString(client, "\r\n"); err == nil {
				p.tunnel(client, origin, br, response)
			}
			return
		}
		if resp.StatusCode < 200 {
			resp.Body.Close()
			continue
		}
		resp.Close = true
		resp.Trailer = nil
		_ = resp.Write(client)
		_ = resp.Body.Close()
		return
	}
}
