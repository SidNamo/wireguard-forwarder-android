// Package engine exposes a userspace WireGuard TCP forwarder through gomobile.
// It never creates an Android VPN interface and only listens on loopback.
package engine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-ini/ini"
	"github.com/windtf/wireproxy"
	"golang.zx2c4.com/wireguard/device"
)

type rule struct {
	Name         string `json:"name"`
	LocalAddress string `json:"localAddress"`
	LocalPort    int    `json:"localPort"`
	TargetHost   string `json:"targetHost"`
	TargetPort   int    `json:"targetPort"`
	Enabled      bool   `json:"enabled"`
	Mode         string `json:"mode"`    // tcp (default) or http-https
	TLSHost      string `json:"tlsHost"` // verified HTTPS name, not a URL
	// AllowedDomains limits a TCP rule to these names (exact or "*.domain"), checked
	// against the TLS SNI or HTTP Host header. Empty means every connection is forwarded.
	AllowedDomains []string `json:"allowedDomains"`
}

var dnsName = regexp.MustCompile(`(?i)^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
var numericAddress = regexp.MustCompile(`^[0-9.]+$`)

type counterWriter struct {
	writer io.Writer
	count  *atomic.Int64
}

func (w counterWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	w.count.Add(int64(n))
	return n, err
}

type session struct {
	tunnel         *wireproxy.VirtualTun
	allowed        []netip.Prefix // AllowedIPs of every peer, used by the proxy
	listeners      []net.Listener
	httpServers    []*http.Server
	httpTransports []*http.Transport
	rules          map[string]rule
	httpActive     atomic.Int64
	mu             sync.Mutex
	active         map[net.Conn]net.Conn
	tx             atomic.Int64
	rx             atomic.Int64
	lastError      string
	closing        bool
}

var state = struct {
	sync.Mutex
	sessions map[string]*session
}{sessions: make(map[string]*session)}

func parseConfig(text string) (*wireproxy.Configuration, error) {
	opts := ini.LoadOptions{Insensitive: true, AllowShadows: true, AllowNonUniqueSections: true}
	cfg, err := ini.LoadSources(opts, []byte(text))
	if err != nil {
		return nil, errors.New("invalid WireGuard config format")
	}
	result := &wireproxy.Configuration{
		Device:  &wireproxy.DeviceConfig{MTU: 1420},
		Resolve: &wireproxy.ResolveConfig{ResolveStrategy: "auto"},
	}
	// Keep keys in memory. Do not write plaintext .conf to Android storage.
	if err := wireproxy.ParseInterface(cfg, result.Device); err != nil {
		return nil, fmt.Errorf("invalid [Interface] settings: %s", sanitizeConfigError(err))
	}
	if err := wireproxy.ParsePeers(cfg, &result.Device.Peers); err != nil {
		return nil, fmt.Errorf("invalid [Peer] settings: %s", sanitizeConfigError(err))
	}
	// Mobile clients commonly sit behind NAT. Keep the peer mapping alive unless
	// the profile explicitly supplies a non-zero interval.
	for i := range result.Device.Peers {
		if result.Device.Peers[i].KeepAlive == 0 {
			result.Device.Peers[i].KeepAlive = 25
		}
	}
	return result, nil
}

func sanitizeConfigError(err error) string {
	message := err.Error()
	for _, marker := range []string{"invalid base64 string:", "key should be 32 bytes:"} {
		if index := strings.Index(message, marker); index >= 0 {
			return message[:index] + marker + " [redacted]"
		}
	}
	return message
}

func validateRules(raw string) ([]rule, error) {
	var rules []rule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, errors.New("invalid forwarding rules JSON")
	}
	seen := make(map[string]bool)
	enabled := make([]rule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		localAddress, err := validateLocalAddress(r.LocalAddress)
		if err != nil {
			return nil, fmt.Errorf("invalid local bind IP in rule %q: %w", r.Name, err)
		}
		r.LocalAddress = localAddress
		if (r.LocalPort != 443 && (r.LocalPort < 1024 || r.LocalPort > 65535)) || r.TargetPort < 1 || r.TargetPort > 65535 {
			return nil, fmt.Errorf("invalid TCP port in rule %q", r.Name)
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(r.TargetHost))
		if err != nil || !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, fmt.Errorf("target must be an IPv4 address in rule %q", r.Name)
		}
		if r.Mode == "" {
			r.Mode = "tcp" // backwards compatibility with existing rules
		}
		if r.Mode != "tcp" && r.Mode != "http-https" {
			return nil, fmt.Errorf("invalid forwarding mode in rule %q", r.Name)
		}
		if r.Mode == "http-https" {
			r.TLSHost = strings.TrimSpace(r.TLSHost)
			if len(r.TLSHost) > 253 || !dnsName.MatchString(r.TLSHost) || numericAddress.MatchString(r.TLSHost) {
				return nil, fmt.Errorf("HTTPS domain must be a valid DNS name in rule %q", r.Name)
			}
		}
		domains, err := normalizeDomainPatterns(r.AllowedDomains)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed domain in rule %q: %w", r.Name, err)
		}
		if r.Mode == "http-https" && len(domains) > 0 {
			return nil, fmt.Errorf("allowed domains apply only to TCP rules, not HTTP -> HTTPS (rule %q)", r.Name)
		}
		r.AllowedDomains = domains
		key := listenerKey(r.LocalAddress, r.LocalPort)
		if seen[key] {
			return nil, fmt.Errorf("duplicate local listener: %s", key)
		}
		seen[key] = true
		enabled = append(enabled, r)
	}
	return enabled, nil
}

func validateLocalAddress(address string) (string, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		address = "127.0.0.1" // backwards compatibility with existing rules
	}
	ip, err := netip.ParseAddr(address)
	if err != nil || !ip.Is4() || !ip.IsLoopback() {
		return "", errors.New("local bind IP must be an IPv4 loopback address (127.0.0.0/8)")
	}
	return ip.String(), nil
}

func listenerKey(address string, port int) string {
	return net.JoinHostPort(address, fmt.Sprintf("%d", port))
}

// StartProfile starts an independent WireGuard userspace tunnel and its profile-specific
// loopback listeners. Each profile owns a separate netstack and device.
func StartProfile(profileID, configText, routesJSON string) error {
	profileID = strings.TrimSpace(profileID)
	if profileID == "" {
		return errors.New("profile ID is required")
	}
	rules, err := validateRules(routesJSON)
	if err != nil {
		return err
	}
	conf, err := parseConfig(configText)
	if err != nil {
		return err
	}

	state.Lock()
	if state.sessions[profileID] != nil {
		state.Unlock()
		return errors.New("profile is already running")
	}
	state.Unlock()

	vt, err := wireproxy.StartWireguard(conf, device.LogLevelError)
	if err != nil {
		return fmt.Errorf("could not initialize WireGuard engine: %w", err)
	}
	s := &session{tunnel: vt, active: make(map[net.Conn]net.Conn), rules: make(map[string]rule),
		allowed: allowedPrefixes(conf)}
	for _, r := range rules {
		address := listenerKey(r.LocalAddress, r.LocalPort)
		l, listenErr := net.Listen("tcp", address)
		if listenErr != nil {
			s.close()
			if r.LocalPort == 443 && (errors.Is(listenErr, syscall.EACCES) || errors.Is(listenErr, syscall.EPERM)) {
				return fmt.Errorf("Android denied local TCP port 443 on %s; use a port such as 8443 (and include :8443 in the URL): %w", r.LocalAddress, listenErr)
			}
			return fmt.Errorf("could not listen on %s: %w", address, listenErr)
		}
		s.listeners = append(s.listeners, l)
		s.rules[address] = r
	}

	state.Lock()
	if state.sessions[profileID] != nil {
		state.Unlock()
		s.close()
		return errors.New("profile is already running")
	}
	state.sessions[profileID] = s
	state.Unlock()

	for i, l := range s.listeners {
		r := rules[i]
		if r.Mode == "http-https" {
			server, transport := newHTTPBridge(r, s.tunnel.Tnet.DialContext,
				&s.tx, &s.rx, &s.httpActive, s.setError)
			s.httpServers = append(s.httpServers, server)
			s.httpTransports = append(s.httpTransports, transport)
			go func() { _ = server.Serve(l) }()
		} else {
			go s.accept(l, r)
		}
	}
	return nil
}

// Start preserves the original single-profile API for older callers.
func Start(configText, routesJSON string) error {
	return StartProfile("default", configText, routesJSON)
}

func (s *session) accept(listener net.Listener, r rule) {
	for {
		client, err := listener.Accept()
		if err != nil {
			return
		} // listener closed on Stop
		go s.forward(client, r)
	}
}

func (s *session) forward(client net.Conn, r rule) {
	// With an allow list, read the requested host first and only open the tunnel
	// connection for an allowed name. The bytes read are replayed unchanged.
	var preface []byte
	if len(r.AllowedDomains) > 0 {
		host, consumed, err := sniffHost(client, sniffTimeout)
		if err != nil || !domainAllowed(host, r.AllowedDomains) {
			if host == "" {
				s.setError(fmt.Sprintf("%s: blocked a connection with no domain name: %v", r.Name, err))
			} else {
				s.setError(fmt.Sprintf("%s: blocked %s (not in allowed domains)", r.Name, host))
			}
			_ = client.Close()
			return
		}
		preface = consumed
	}
	target := net.JoinHostPort(r.TargetHost, fmt.Sprintf("%d", r.TargetPort))
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	upstream, err := s.tunnel.Tnet.DialContext(ctx, "tcp", target)
	cancel()
	if err != nil {
		s.setError(fmt.Sprintf("%s (%s): %v", r.Name, target, err))
		_ = client.Close()
		return
	}
	if len(preface) > 0 {
		n, err := upstream.Write(preface)
		s.tx.Add(int64(n))
		if err != nil {
			s.setError(fmt.Sprintf("%s (%s): %v", r.Name, target, err))
			_ = upstream.Close()
			_ = client.Close()
			return
		}
	}
	if !s.track(client, upstream) {
		_ = client.Close()
		_ = upstream.Close()
		return
	}
	// Preserve TCP half-close so HTTP uploads/downloads are not prematurely cut.
	pipe(client, client, upstream, &s.tx, &s.rx)
	s.untrack(client)
}

// track registers an open connection pair so closing the profile closes it. It reports
// false when the profile is already closing.
func (s *session) track(client, upstream net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.active[client] = upstream
	return true
}

func (s *session) untrack(client net.Conn) {
	s.mu.Lock()
	delete(s.active, client)
	s.mu.Unlock()
}

// allowedPrefixes collects the AllowedIPs of every peer in the profile.
func allowedPrefixes(conf *wireproxy.Configuration) []netip.Prefix {
	var out []netip.Prefix
	for _, peer := range conf.Device.Peers {
		for _, prefix := range peer.AllowedIPs {
			out = append(out, prefix.Masked())
		}
	}
	return out
}

func (s *session) setError(message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closing {
		s.lastError = message
	}
}

func (s *session) close() {
	s.mu.Lock()
	s.closing = true
	for client, upstream := range s.active {
		_ = client.Close()
		_ = upstream.Close()
	}
	s.mu.Unlock()
	for _, server := range s.httpServers {
		_ = server.Close()
	}
	for _, transport := range s.httpTransports {
		transport.CloseIdleConnections()
	}
	for _, l := range s.listeners {
		_ = l.Close()
	}
	if s.tunnel != nil {
		s.tunnel.Dev.Close()
	}
}

// StopProfile closes one profile's listeners, active connections, and WireGuard device.
func StopProfile(profileID string) {
	state.Lock()
	s := state.sessions[profileID]
	delete(state.sessions, profileID)
	state.Unlock()
	if s != nil {
		s.close()
	}
}

// StopAll closes every running profile.
func StopAll() {
	state.Lock()
	sessions := state.sessions
	state.sessions = make(map[string]*session)
	state.Unlock()
	for _, s := range sessions {
		s.close()
	}
}

// Stop preserves the original API and stops all profiles.
func Stop() {
	StopAll()
}

// Probe keeps the original API for rules bound to the default loopback address.
func Probe(localPort int) error {
	return ProbeAtProfile("default", "127.0.0.1", localPort)
}

// ProbeAt keeps the original API for the default profile.
func ProbeAt(localAddress string, localPort int) error {
	return ProbeAtProfile("default", localAddress, localPort)
}

// ProbeAtProfile attempts an actual TCP connection through the selected profile.
func ProbeAtProfile(profileID, localAddress string, localPort int) error {
	address, err := validateLocalAddress(localAddress)
	if err != nil {
		return err
	}
	state.Lock()
	s := state.sessions[profileID]
	state.Unlock()
	if s == nil {
		return errors.New("profile is not running")
	}
	r, ok := s.rules[listenerKey(address, localPort)]
	if !ok {
		return errors.New("unknown local listener")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, err := s.tunnel.Tnet.DialContext(ctx, "tcp", net.JoinHostPort(r.TargetHost, fmt.Sprintf("%d", r.TargetPort)))
	if err != nil {
		return fmt.Errorf("TCP probe failed: %w", err)
	}
	if r.Mode == "http-https" {
		tlsConn := tls.Client(c, &tls.Config{ServerName: r.TLSHost, MinVersion: tls.VersionTLS12})
		defer tlsConn.Close()
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("HTTPS certificate/handshake failed: %w", err)
		}
		return nil
	}
	return c.Close()
}

// StatsProfile returns state and byte counters for one profile. It does not expose keys.
func StatsProfile(profileID string) string {
	state.Lock()
	s := state.sessions[profileID]
	state.Unlock()
	if s == nil {
		return `{"running":false,"tx":0,"rx":0,"active":0,"error":""}`
	}
	s.mu.Lock()
	active := len(s.active) + int(s.httpActive.Load())
	last := s.lastError
	s.mu.Unlock()
	doc := struct {
		Running bool   `json:"running"`
		TX      int64  `json:"tx"`
		RX      int64  `json:"rx"`
		Active  int    `json:"active"`
		Error   string `json:"error"`
	}{true, s.tx.Load(), s.rx.Load(), active, last}
	out, _ := json.Marshal(doc)
	return string(out)
}

// Stats preserves the original API for the default profile.
func Stats() string {
	return StatsProfile("default")
}
