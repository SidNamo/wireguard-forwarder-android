package engine

// A loopback proxy shared by all profiles, for apps that let the user set a proxy.
// Point the app at 127.0.0.1:<port>. Each connection is routed by its destination:
//   - an address inside a running profile's AllowedIPs -> that profile's WireGuard tunnel
//   - anything else                                   -> an ordinary connection from this app
// A name (for example from SOCKS5 remote DNS or HTTP CONNECT) is looked up with the
// phone's DNS first, so a name whose DNS record points into AllowedIPs also takes the tunnel.
// Ordinary connections leave through whatever VPN the phone already uses, exactly as if
// the app had connected without the proxy.
// One port serves both SOCKS5 (CONNECT) and HTTP (CONNECT and plain http:// requests).

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	proxyHandshakeTimeout = 20 * time.Second
	proxyDialTimeout      = 12 * time.Second
	proxyLookupTimeout    = 8 * time.Second
)

type localProxy struct {
	listener net.Listener
	port     int
	mu       sync.Mutex
	conns    map[net.Conn]net.Conn // client -> upstream (nil until dialed)
	closing  bool
	tunneled atomic.Int64 // connections sent through WireGuard
	direct   atomic.Int64 // connections sent without WireGuard
}

var proxyState struct {
	sync.Mutex
	p *localProxy
}

// StartProxy listens on 127.0.0.1:port. Calling it again with the same port does nothing;
// a different port restarts the proxy on the new port.
func StartProxy(port int) error {
	if port < 1024 || port > 65535 {
		return errors.New("proxy port must be between 1024 and 65535")
	}
	proxyState.Lock()
	defer proxyState.Unlock()
	if p := proxyState.p; p != nil {
		if p.port == port {
			return nil
		}
		p.close()
		proxyState.p = nil
	}
	l, err := net.Listen("tcp", listenerKey("127.0.0.1", port))
	if err != nil {
		return fmt.Errorf("could not listen on 127.0.0.1:%d: %w", port, err)
	}
	p := &localProxy{listener: l, port: port, conns: make(map[net.Conn]net.Conn)}
	proxyState.p = p
	go p.serve()
	return nil
}

// StopProxy closes the proxy listener and every connection made through it.
func StopProxy() {
	proxyState.Lock()
	p := proxyState.p
	proxyState.p = nil
	proxyState.Unlock()
	if p != nil {
		p.close()
	}
}

// ProxyStats reports whether the proxy is running, its port and connection counts.
func ProxyStats() string {
	proxyState.Lock()
	p := proxyState.p
	proxyState.Unlock()
	doc := struct {
		Running  bool  `json:"running"`
		Port     int   `json:"port"`
		Active   int   `json:"active"`
		Tunneled int64 `json:"tunneled"`
		Direct   int64 `json:"direct"`
	}{}
	if p != nil {
		p.mu.Lock()
		doc.Running, doc.Port, doc.Active = true, p.port, len(p.conns)
		p.mu.Unlock()
		doc.Tunneled, doc.Direct = p.tunneled.Load(), p.direct.Load()
	}
	out, _ := json.Marshal(doc)
	return string(out)
}

func (p *localProxy) serve() {
	for {
		client, err := p.listener.Accept()
		if err != nil {
			return // listener closed by StopProxy
		}
		p.mu.Lock()
		if p.closing {
			p.mu.Unlock()
			_ = client.Close()
			return
		}
		p.conns[client] = nil
		p.mu.Unlock()
		go p.handle(client)
	}
}

func (p *localProxy) close() {
	p.mu.Lock()
	p.closing = true
	_ = p.listener.Close()
	for client, upstream := range p.conns {
		_ = client.Close()
		if upstream != nil {
			_ = upstream.Close()
		}
	}
	p.mu.Unlock()
}

// setUpstream records the dialed connection so StopProxy can close it. It reports false
// when the proxy is already stopping.
func (p *localProxy) setUpstream(client, upstream net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return false
	}
	p.conns[client] = upstream
	return true
}

func (p *localProxy) handle(client net.Conn) {
	defer func() {
		_ = client.Close()
		p.mu.Lock()
		delete(p.conns, client)
		p.mu.Unlock()
	}()
	_ = client.SetDeadline(time.Now().Add(proxyHandshakeTimeout))
	reader := bufio.NewReader(client)
	first, err := reader.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		p.socks5(client, reader)
	} else {
		p.httpProxy(client, reader)
	}
}

// route is where one proxied connection goes.
type route struct {
	session *session // nil for an ordinary connection
	target  string   // host:port to dial
}

// pickRoute chooses the profile whose AllowedIPs most specifically contain the
// destination. A name is looked up first; without a match the connection goes direct.
func pickRoute(ctx context.Context, host string, port int) route {
	host = strings.TrimSuffix(strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]"), ".")
	portText := strconv.Itoa(port)
	direct := route{target: net.JoinHostPort(host, portText)}
	if addr, err := netip.ParseAddr(host); err == nil {
		if s := sessionFor(addr.Unmap()); s != nil {
			return route{session: s, target: net.JoinHostPort(addr.Unmap().String(), portText)}
		}
		return direct
	}
	if host == "" || host == "localhost" || !hasTunnelSessions() {
		return direct
	}
	lookupCtx, cancel := context.WithTimeout(ctx, proxyLookupTimeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", host)
	if err != nil {
		return direct
	}
	for _, addr := range addrs {
		if s := sessionFor(addr.Unmap()); s != nil {
			return route{session: s, target: net.JoinHostPort(addr.Unmap().String(), portText)}
		}
	}
	return direct
}

func hasTunnelSessions() bool {
	state.Lock()
	defer state.Unlock()
	return len(state.sessions) > 0
}

// sessionFor returns the running profile with the longest AllowedIPs prefix containing
// addr. Ties go to the profile ID that sorts first so the choice is stable.
func sessionFor(addr netip.Addr) *session {
	state.Lock()
	ids := make([]string, 0, len(state.sessions))
	for id := range state.sessions {
		ids = append(ids, id)
	}
	sessions := make(map[string]*session, len(ids))
	for _, id := range ids {
		sessions[id] = state.sessions[id]
	}
	state.Unlock()
	sort.Strings(ids)
	var best *session
	bestBits := -1
	for _, id := range ids {
		for _, prefix := range sessions[id].allowed {
			if prefix.Bits() > bestBits && prefix.Contains(addr) {
				best, bestBits = sessions[id], prefix.Bits()
			}
		}
	}
	return best
}

func (p *localProxy) dial(host string, port int) (net.Conn, *session, error) {
	ctx, cancel := context.WithTimeout(context.Background(), proxyDialTimeout+proxyLookupTimeout)
	defer cancel()
	r := pickRoute(ctx, host, port)
	dialCtx, cancelDial := context.WithTimeout(ctx, proxyDialTimeout)
	defer cancelDial()
	if r.session != nil {
		upstream, err := r.session.tunnel.Tnet.DialContext(dialCtx, "tcp", r.target)
		if err != nil {
			r.session.setError(fmt.Sprintf("proxy %s (%s): %v", host, r.target, err))
			return nil, nil, err
		}
		p.tunneled.Add(1)
		return upstream, r.session, nil
	}
	var d net.Dialer
	upstream, err := d.DialContext(dialCtx, "tcp", r.target)
	if err != nil {
		return nil, nil, err
	}
	p.direct.Add(1)
	return upstream, nil, nil
}

// relay copies data until both sides finish. Tunnel connections are also registered
// with their profile so stopping the profile closes them and they count in its stats.
func (p *localProxy) relay(client net.Conn, clientReader io.Reader, upstream net.Conn, s *session) {
	if !p.setUpstream(client, upstream) {
		_ = upstream.Close()
		return
	}
	_ = client.SetDeadline(time.Time{})
	if s == nil {
		pipe(client, clientReader, upstream, nil, nil)
		return
	}
	if !s.track(client, upstream) {
		_ = upstream.Close()
		return
	}
	pipe(client, clientReader, upstream, &s.tx, &s.rx)
	s.untrack(client)
}

func (p *localProxy) socks5(client net.Conn, r *bufio.Reader) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(r, head); err != nil {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(r, methods); err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{0x00}) {
		_, _ = client.Write([]byte{0x05, 0xff}) // only "no authentication" is offered
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	request := make([]byte, 4)
	if _, err := io.ReadFull(r, request); err != nil || request[0] != 0x05 {
		return
	}
	reply := func(code byte) { _, _ = client.Write([]byte{0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) }
	var host string
	switch request[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = netip.AddrFrom4([4]byte(b)).String()
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = netip.AddrFrom16([16]byte(b)).String()
	case 0x03:
		size, err := r.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, int(size))
		if _, err := io.ReadFull(r, b); err != nil {
			return
		}
		host = string(b)
	default:
		reply(0x08) // address type not supported
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(r, portBytes); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBytes))
	if request[1] != 0x01 {
		reply(0x07) // only CONNECT is supported
		return
	}
	if port == 0 {
		reply(0x02)
		return
	}
	upstream, s, err := p.dial(host, port)
	if err != nil {
		if strings.Contains(err.Error(), "refused") {
			reply(0x05)
		} else {
			reply(0x04)
		}
		return
	}
	reply(0x00)
	p.relay(client, r, upstream, s)
}

func (p *localProxy) httpProxy(client net.Conn, r *bufio.Reader) {
	req, err := http.ReadRequest(r)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		host, portText, err := net.SplitHostPort(req.Host)
		port, convErr := strconv.Atoi(portText)
		if err != nil || convErr != nil || port < 1 || port > 65535 {
			writeProxyStatus(client, http.StatusBadRequest, "CONNECT needs host:port")
			return
		}
		upstream, s, err := p.dial(host, port)
		if err != nil {
			writeProxyStatus(client, http.StatusBadGateway, err.Error())
			return
		}
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			_ = upstream.Close()
			return
		}
		p.relay(client, r, upstream, s)
		return
	}
	if req.URL == nil || req.URL.Scheme != "http" || req.URL.Host == "" {
		writeProxyStatus(client, http.StatusBadRequest, "only http:// URLs and CONNECT are supported")
		return
	}
	port := 80
	if text := req.URL.Port(); text != "" {
		if port, err = strconv.Atoi(text); err != nil || port < 1 || port > 65535 {
			writeProxyStatus(client, http.StatusBadRequest, "invalid port")
			return
		}
	}
	upstream, s, err := p.dial(req.URL.Hostname(), port)
	if err != nil {
		writeProxyStatus(client, http.StatusBadGateway, err.Error())
		return
	}
	for _, name := range []string{"Proxy-Connection", "Proxy-Authorization", "Keep-Alive", "Connection"} {
		req.Header.Del(name)
	}
	req.Close = true // one request per connection; the server closes after its response
	req.RequestURI = ""
	if err := req.Write(upstream); err != nil {
		_ = upstream.Close()
		writeProxyStatus(client, http.StatusBadGateway, err.Error())
		return
	}
	p.relay(client, r, upstream, s)
}

func writeProxyStatus(client net.Conn, code int, message string) {
	body := fmt.Sprintf("%d %s: %s\n", code, http.StatusText(code), message)
	_, _ = fmt.Fprintf(client, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\n"+
		"Connection: close\r\nContent-Length: %d\r\n\r\n%s", code, http.StatusText(code), len(body), body)
}

// pipe copies both directions, keeps TCP half-close, then closes both connections.
// Byte counters are optional.
func pipe(client net.Conn, clientReader io.Reader, upstream net.Conn, tx, rx *atomic.Int64) {
	var toUpstream io.Writer = upstream
	var toClient io.Writer = client
	if tx != nil {
		toUpstream = counterWriter{upstream, tx}
	}
	if rx != nil {
		toClient = counterWriter{client, rx}
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(toUpstream, clientReader)
		if c, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(toClient, upstream)
		if c, ok := client.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
	}()
	wg.Wait()
	_ = upstream.Close()
	_ = client.Close()
}
