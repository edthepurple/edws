package main

import (
	"crypto/tls"
	"encoding/binary"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"github.com/xtaci/smux"
)

const (
	TCP_FORWARD = 1
	UDP_FORWARD = 2
)

type ForwardRule struct {
	srcPort    string
	targetPort string
	proto      int
}

type UDPSession struct {
	conn       *net.UDPConn
	stream     *smux.Stream
	clientAddr *net.UDPAddr
	lastActive time.Time
	mu         sync.Mutex
}

type RelayConnection struct {
	host      string
	conn      net.Conn
	session   *smux.Session
	active    atomic.Bool
	connected atomic.Bool
	lastCheck time.Time
	mu        sync.Mutex
}

type RelayManager struct {
	relays        []*RelayConnection
	activeRelay   atomic.Value // *RelayConnection
	token         string
	forwardRules  string
	strategy      string // "multi" or "failover"
	reconnectChan chan string
	mu            sync.RWMutex
}

// wsConn wraps a gorilla/websocket.Conn to implement net.Conn for smux.
type wsConn struct {
	ws     *websocket.Conn
	reader io.Reader
	rmu    sync.Mutex
	wmu    sync.Mutex
}

func newWsConn(ws *websocket.Conn) *wsConn {
	return &wsConn{ws: ws}
}

func (c *wsConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()

	for {
		if c.reader != nil {
			n, err := c.reader.Read(p)
			if err == io.EOF {
				c.reader = nil
				if n > 0 {
					return n, nil
				}
				continue
			}
			return n, err
		}
		_, r, err := c.ws.NextReader()
		if err != nil {
			return 0, err
		}
		c.reader = r
	}
}

func (c *wsConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	err := c.ws.WriteMessage(websocket.BinaryMessage, p)
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *wsConn) Close() error {
	return c.ws.Close()
}

func (c *wsConn) LocalAddr() net.Addr {
	return c.ws.LocalAddr()
}

func (c *wsConn) RemoteAddr() net.Addr {
	return c.ws.RemoteAddr()
}

func (c *wsConn) SetDeadline(t time.Time) error {
	if err := c.ws.SetReadDeadline(t); err != nil {
		return err
	}
	return c.ws.SetWriteDeadline(t)
}

func (c *wsConn) SetReadDeadline(t time.Time) error {
	return c.ws.SetReadDeadline(t)
}

func (c *wsConn) SetWriteDeadline(t time.Time) error {
	return c.ws.SetWriteDeadline(t)
}

var (
	mode       = flag.String("mode", "", "Mode: relay or vpn")
	port       = flag.String("port", "", "Relay server port")
	host       = flag.String("host", "", "Relay server host:port (comma-separated for multiple servers)")
	token      = flag.String("token", "", "Authentication token")
	forward    = flag.String("forward", "", "TCP port forwarding (src,target;src,target)")
	forwardudp = flag.String("forwardudp", "", "UDP port forwarding (src,target;src,target)")
	strategy   = flag.String("strategy", "multi", "Strategy: multi (all relays active) or failover (one active at a time)")
	certFile   = flag.String("cert", "", "TLS certificate file (PEM)")
	keyFile    = flag.String("key", "", "TLS private key file (PEM)")
	wsPath     = flag.String("wspath", "/ws", "WebSocket endpoint path")
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  64 * 1024,
	WriteBufferSize: 64 * 1024,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

func main() {
	flag.Parse()

	if *token == "" {
		log.Fatal("Token is required")
	}

	if *mode == "relay" {
		if *port == "" {
			log.Fatal("Port is required for relay mode")
		}
		runRelay()
	} else if *mode == "vpn" {
		if *host == "" {
			log.Fatal("Host is required for vpn mode")
		}
		runVPN()
	} else {
		log.Fatal("Invalid mode. Use 'relay' or 'vpn'")
	}
}

func runRelay() {
	mux := http.NewServeMux()
	mux.HandleFunc(*wsPath, handleWebSocket)

	addr := ":" + *port

	if *certFile != "" && *keyFile != "" {
		log.Printf("Relay server listening on %s (TLS, wss://) path=%s", addr, *wsPath)
		server := &http.Server{
			Addr:    addr,
			Handler: mux,
			TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		}
		if err := server.ListenAndServeTLS(*certFile, *keyFile); err != nil {
			log.Fatalf("Failed to start relay server: %v", err)
		}
	} else {
		log.Printf("Relay server listening on %s (plain HTTP, ws://) path=%s", addr, *wsPath)
		server := &http.Server{
			Addr:    addr,
			Handler: mux,
		}
		if err := server.ListenAndServe(); err != nil {
			log.Fatalf("Failed to start relay server: %v", err)
		}
	}
}

func handleWebSocket(w http.ResponseWriter, r *http.Request) {
	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("WebSocket upgrade error: %v", err)
		return
	}

	ws.SetCloseHandler(func(code int, text string) error { return nil })

	conn := newWsConn(ws)
	handleRelayConnection(conn)
}

func handleRelayConnection(conn net.Conn) {
	defer conn.Close()

	// Authenticate: read exact token length
	tokLen := len(*token)
	tokBuf := make([]byte, tokLen)
	if _, err := io.ReadFull(conn, tokBuf); err != nil {
		log.Printf("Auth read error from %s: %v", conn.RemoteAddr(), err)
		return
	}
	if string(tokBuf) != *token {
		log.Printf("Authentication failed from %s", conn.RemoteAddr())
		return
	}

	// Send OK
	if _, err := conn.Write([]byte("OK")); err != nil {
		log.Printf("Failed to write OK to %s: %v", conn.RemoteAddr(), err)
		return
	}
	log.Printf("VPN client authenticated: %s", conn.RemoteAddr())

	// Receive forward rules from VPN client
	lenBuf := make([]byte, 2)
	if _, err := io.ReadFull(conn, lenBuf); err != nil {
		log.Printf("Failed to read forward rules length: %v", err)
		return
	}
	ruleLen := binary.BigEndian.Uint16(lenBuf)
	
	var forwardRules, forwardudpRules string
	if ruleLen > 0 {
		ruleBuf := make([]byte, ruleLen)
		if _, err := io.ReadFull(conn, ruleBuf); err != nil {
			log.Printf("Failed to read forward rules: %v", err)
			return
		}

		// Parse received rules: "tcp_rules|udp_rules"
		parts := strings.Split(string(ruleBuf), "|")
		if len(parts) >= 1 {
			forwardRules = parts[0]
		}
		if len(parts) >= 2 {
			forwardudpRules = parts[1]
		}
		log.Printf("Received forward rules - TCP: %s, UDP: %s", forwardRules, forwardudpRules)
	}

	// Create smux session with optimized config
	smuxConfig := smux.DefaultConfig()
	smuxConfig.MaxReceiveBuffer = 4 * 1024 * 1024
	smuxConfig.MaxStreamBuffer = 1 * 1024 * 1024
	smuxConfig.KeepAliveInterval = 10 * time.Second
	smuxConfig.KeepAliveTimeout = 30 * time.Second

	session, err := smux.Server(conn, smuxConfig)
	if err != nil {
		log.Printf("Failed to create smux session: %v", err)
		return
	}
	defer session.Close()

	log.Printf("Relay server ready to accept streams")

	// Accept streams and forward to local services
	for {
		stream, err := session.AcceptStream()
		if err != nil {
			log.Printf("Session closed: %v", err)
			return
		}

		go handleIncomingStream(stream)
	}
}

func handleIncomingStream(stream *smux.Stream) {
	defer stream.Close()

	// Read forward header
	header := make([]byte, 2)
	if _, err := io.ReadFull(stream, header); err != nil {
		return
	}

	proto := header[0]
	portLen := header[1]
	if portLen == 0 {
		return
	}
	
	portBuf := make([]byte, portLen)
	if _, err := io.ReadFull(stream, portBuf); err != nil {
		return
	}

	targetPort := string(portBuf)

	if proto == TCP_FORWARD {
		handleTCPStream(stream, targetPort)
	} else if proto == UDP_FORWARD {
		handleUDPStream(stream, targetPort)
	}
}

func handleTCPStream(stream *smux.Stream, targetPort string) {
	target, err := net.Dial("tcp", "127.0.0.1:"+targetPort)
	if err != nil {
		log.Printf("Failed to connect to local target %s: %v", targetPort, err)
		return
	}
	defer target.Close()

	if tcpConn, ok := target.(*net.TCPConn); ok {
		tcpConn.SetNoDelay(true)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			n, err := stream.Read(buf)
			if err != nil {
				target.Close()
				return
			}
			if n > 0 {
				if _, err := target.Write(buf[:n]); err != nil {
					return
				}
			}
		}
	}()

	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			n, err := target.Read(buf)
			if err != nil {
				stream.Close()
				return
			}
			if n > 0 {
				if _, err := stream.Write(buf[:n]); err != nil {
					return
				}
			}
		}
	}()

	wg.Wait()
}

func handleUDPStream(stream *smux.Stream, targetPort string) {
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:"+targetPort)
	if err != nil {
		log.Printf("Failed to resolve UDP target %s: %v", targetPort, err)
		return
	}

	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		log.Printf("Failed to dial UDP target %s: %v", targetPort, err)
		return
	}
	defer conn.Close()

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			lenBuf := make([]byte, 2)
			if _, err := io.ReadFull(stream, lenBuf); err != nil {
				return
			}
			length := binary.BigEndian.Uint16(lenBuf)
			if int(length) > len(buf) {
				return
			}
			if _, err := io.ReadFull(stream, buf[:length]); err != nil {
				return
			}
			if _, err := conn.Write(buf[:length]); err != nil {
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		buf := make([]byte, 16*1024)
		for {
			conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if n > 65535 {
				return
			}
			lenBuf := make([]byte, 2)
			binary.BigEndian.PutUint16(lenBuf, uint16(n))
			if _, err := stream.Write(lenBuf); err != nil {
				return
			}
			if _, err := stream.Write(buf[:n]); err != nil {
				return
			}
		}
	}()

	wg.Wait()
}

func runVPN() {
	if *strategy != "multi" && *strategy != "failover" {
		log.Fatalf("Invalid strategy '%s'. Use 'multi' or 'failover'", *strategy)
	}

	hosts := strings.Split(*host, ",")
	for i := range hosts {
		hosts[i] = strings.TrimSpace(hosts[i])
	}

	log.Printf("Configuring VPN with %d relay servers: %v", len(hosts), hosts)
	log.Printf("Strategy: %s", *strategy)

	forwardRules := *forward + "|" + *forwardudp

	manager := &RelayManager{
		relays:        make([]*RelayConnection, len(hosts)),
		token:         *token,
		forwardRules:  forwardRules,
		strategy:      *strategy,
		reconnectChan: make(chan string, len(hosts)),
	}

	for i, h := range hosts {
		manager.relays[i] = &RelayConnection{
			host: h,
		}
	}

	var wg sync.WaitGroup
	for _, relay := range manager.relays {
		wg.Add(1)
		go func(r *RelayConnection) {
			defer wg.Done()
			manager.maintainConnection(r)
		}(relay)
	}

	go manager.monitorRelays()

	wg.Wait()
}

func buildWSURL(hostAddr string) string {
	scheme := "ws"
	if *certFile != "" && *keyFile != "" {
		scheme = "wss"
	}
	if !strings.Contains(hostAddr, ":") {
		if scheme == "wss" {
			hostAddr += ":443"
		} else {
			hostAddr += ":80"
		}
	}
	return scheme + "://" + hostAddr + *wsPath
}

func (rm *RelayManager) maintainConnection(relay *RelayConnection) {
	for {
		log.Printf("[%s] Connecting to relay server...", relay.host)

		wsURL := buildWSURL(relay.host)

		dialer := websocket.Dialer{
			HandshakeTimeout: 10 * time.Second,
		}

		if *certFile != "" && *keyFile != "" {
			cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
			if err != nil {
				log.Printf("[%s] Failed to load TLS keypair: %v", relay.host, err)
				time.Sleep(2 * time.Second)
				continue
			}
			dialer.TLSClientConfig = &tls.Config{
				Certificates: []tls.Certificate{cert},
			}
		}

		ws, _, err := dialer.Dial(wsURL, nil)
		if err != nil {
			log.Printf("[%s] Failed to connect: %v. Retrying in 2s...", relay.host, err)
			relay.connected.Store(false)
			time.Sleep(2 * time.Second)
			continue
		}

		conn := newWsConn(ws)

		// Authenticate
		if _, err := conn.Write([]byte(rm.token)); err != nil {
			log.Printf("[%s] Failed to send token: %v", relay.host, err)
			conn.Close()
			relay.connected.Store(false)
			time.Sleep(2 * time.Second)
			continue
		}

		okBuf := make([]byte, 2)
		if _, err := io.ReadFull(conn, okBuf); err != nil || string(okBuf) != "OK" {
			log.Printf("[%s] Authentication failed: %v", relay.host, err)
			conn.Close()
			relay.connected.Store(false)
			time.Sleep(2 * time.Second)
			continue
		}

		// Send forward rules
		ruleLen := make([]byte, 2)
		if len(rm.forwardRules) > 0xFFFF {
			log.Printf("[%s] Forward rules too long", relay.host)
			conn.Close()
			relay.connected.Store(false)
			time.Sleep(2 * time.Second)
			continue
		}
		binary.BigEndian.PutUint16(ruleLen, uint16(len(rm.forwardRules)))
		if _, err := conn.Write(ruleLen); err != nil {
			log.Printf("[%s] Failed to send forward rules length: %v", relay.host, err)
			conn.Close()
			relay.connected.Store(false)
			time.Sleep(2 * time.Second)
			continue
		}
		if len(rm.forwardRules) > 0 {
			if _, err := conn.Write([]byte(rm.forwardRules)); err != nil {
				log.Printf("[%s] Failed to send forward rules: %v", relay.host, err)
				conn.Close()
				relay.connected.Store(false)
				time.Sleep(2 * time.Second)
				continue
			}
		}

		log.Printf("[%s] Connected and authenticated via WebSocket", relay.host)

		// Create smux session
		smuxConfig := smux.DefaultConfig()
		smuxConfig.MaxReceiveBuffer = 4 * 1024 * 1024
		smuxConfig.MaxStreamBuffer = 1 * 1024 * 1024
		smuxConfig.KeepAliveInterval = 10 * time.Second
		smuxConfig.KeepAliveTimeout = 30 * time.Second

		session, err := smux.Client(conn, smuxConfig)
		if err != nil {
			log.Printf("[%s] Failed to create smux session: %v", relay.host, err)
			conn.Close()
			relay.connected.Store(false)
			time.Sleep(2 * time.Second)
			continue
		}

		relay.mu.Lock()
		relay.conn = conn
		relay.session = session
		relay.lastCheck = time.Now()
		relay.mu.Unlock()
		relay.connected.Store(true)

		select {
		case rm.reconnectChan <- relay.host:
		default:
		}

		// Start listeners and handle connections
		rm.handleVPNSession(relay, session)

		relay.mu.Lock()
		relay.active.Store(false)
		relay.connected.Store(false)
		relay.mu.Unlock()

		session.Close()
		conn.Close()
		log.Printf("[%s] Connection lost. Reconnecting in 2s...", relay.host)

		select {
		case rm.reconnectChan <- relay.host:
		default:
		}

		time.Sleep(2 * time.Second)
	}
}

func (rm *RelayManager) monitorRelays() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			rm.checkAndSwitchRelay()
		case <-rm.reconnectChan:
			rm.checkAndSwitchRelay()
		}
	}
}

func (r *RelayConnection) sessionIsClosed() bool {
	r.mu.Lock()
	sess := r.session
	r.mu.Unlock()
	if sess == nil {
		return true
	}
	return sess.IsClosed()
}

func (rm *RelayManager) checkAndSwitchRelay() {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	if rm.strategy == "multi" {
		for _, relay := range rm.relays {
			sessClosed := relay.sessionIsClosed()
			if relay.connected.Load() && !sessClosed {
				if !relay.active.Load() {
					relay.active.Store(true)
					log.Printf("[%s] Marked as ACTIVE (multi strategy)", relay.host)
				}
			} else {
				if relay.active.Load() {
					relay.active.Store(false)
					log.Printf("[%s] Marked as INACTIVE (disconnected)", relay.host)
				}
			}
		}
		return
	}

	// Failover strategy
	currentActive := rm.activeRelay.Load()
	var currentRelay *RelayConnection
	if currentActive != nil {
		currentRelay = currentActive.(*RelayConnection)
	}

	if currentRelay != nil && currentRelay.connected.Load() && !currentRelay.sessionIsClosed() {
		return
	}

	if currentRelay != nil {
		currentRelay.active.Store(false)
		log.Printf("[%s] Marked as inactive", currentRelay.host)
	}

	for _, relay := range rm.relays {
		if relay.connected.Load() && !relay.sessionIsClosed() {
			relay.active.Store(true)
			rm.activeRelay.Store(relay)
			log.Printf("[%s] Promoted to ACTIVE relay (failover strategy)", relay.host)
			return
		}
	}

	if currentRelay != nil {
		log.Printf("WARNING: No relay servers available, waiting for reconnection...")
	}
}

func (rm *RelayManager) handleVPNSession(relay *RelayConnection, session *smux.Session) {
	// Parse forward rules
	parts := strings.Split(rm.forwardRules, "|")
	var forwardRules, forwardudpRules string
	if len(parts) >= 1 {
		forwardRules = parts[0]
	}
	if len(parts) >= 2 {
		forwardudpRules = parts[1]
	}

	tcpRules := parseForwardRules(forwardRules, TCP_FORWARD)
	udpRules := parseForwardRules(forwardudpRules, UDP_FORWARD)

	listeners := make([]io.Closer, 0)
	defer func() {
		for _, l := range listeners {
			l.Close()
		}
	}()

	// Start TCP forwarders
	for _, rule := range tcpRules {
		listener, err := net.Listen("tcp", ":"+rule.srcPort)
		if err != nil {
			log.Printf("[%s] Failed to listen on TCP port %s: %v", relay.host, rule.srcPort, err)
			continue
		}
		listeners = append(listeners, listener)
		go startTCPForwarderWithListener(relay, session, rule, listener)
	}

	// Start UDP forwarders
	for _, rule := range udpRules {
		addr, err := net.ResolveUDPAddr("udp", ":"+rule.srcPort)
		if err != nil {
			log.Printf("[%s] Failed to resolve UDP address %s: %v", relay.host, rule.srcPort, err)
			continue
		}
		udpConn, err := net.ListenUDP("udp", addr)
		if err != nil {
			log.Printf("[%s] Failed to listen on UDP port %s: %v", relay.host, rule.srcPort, err)
			continue
		}
		listeners = append(listeners, udpConn)
		go startUDPForwarderWithConn(relay, session, rule, udpConn)
	}

	// Keep session alive
	for !session.IsClosed() {
		time.Sleep(1 * time.Second)
	}
}

func startTCPForwarderWithListener(relay *RelayConnection, session *smux.Session, rule ForwardRule, listener net.Listener) {
	defer listener.Close()

	log.Printf("[%s] Forwarding TCP %s -> %s", relay.host, rule.srcPort, rule.targetPort)

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("[%s] TCP accept error on %s: %v", relay.host, rule.srcPort, err)
			return
		}

		go func(c net.Conn) {
			defer c.Close()

			if !relay.active.Load() {
				return
			}

			if tcpConn, ok := c.(*net.TCPConn); ok {
				tcpConn.SetNoDelay(true)
			}

			stream, err := session.OpenStream()
			if err != nil {
				log.Printf("[%s] Failed to open stream for TCP forward: %v", relay.host, err)
				return
			}
			defer stream.Close()

			// Send forward header
			header := []byte{TCP_FORWARD}
			portBytes := []byte(rule.targetPort)
			if len(portBytes) > 255 {
				log.Printf("Target port string too long: %s", rule.targetPort)
				return
			}
			header = append(header, byte(len(portBytes)))
			header = append(header, portBytes...)
			if _, err := stream.Write(header); err != nil {
				log.Printf("[%s] Failed to write header to stream: %v", relay.host, err)
				return
			}

			// Bidirectional copy
			var wg sync.WaitGroup
			wg.Add(2)

			go func() {
				defer wg.Done()
				buf := make([]byte, 16*1024)
				for {
					n, err := c.Read(buf)
					if err != nil {
						stream.Close()
						return
					}
					if n > 0 {
						if _, err := stream.Write(buf[:n]); err != nil {
							return
						}
					}
				}
			}()

			go func() {
				defer wg.Done()
				buf := make([]byte, 16*1024)
				for {
					n, err := stream.Read(buf)
					if err != nil {
						c.Close()
						return
					}
					if n > 0 {
						if _, err := c.Write(buf[:n]); err != nil {
							return
						}
					}
				}
			}()

			wg.Wait()
		}(conn)
	}
}

func startUDPForwarderWithConn(relay *RelayConnection, session *smux.Session, rule ForwardRule, conn *net.UDPConn) {
	defer conn.Close()

	log.Printf("[%s] Forwarding UDP %s -> %s", relay.host, rule.srcPort, rule.targetPort)

	sessions := make(map[string]*UDPSession)
	var sessionsMu sync.RWMutex

	stopCleanup := make(chan struct{})
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCleanup:
				return
			case <-ticker.C:
				sessionsMu.Lock()
				now := time.Now()
				for key, sess := range sessions {
					sess.mu.Lock()
					if now.Sub(sess.lastActive) > 2*time.Minute {
						_ = sess.stream.Close()
						delete(sessions, key)
					}
					sess.mu.Unlock()
				}
				sessionsMu.Unlock()
			}
		}
	}()
	defer close(stopCleanup)

	buf := make([]byte, 16*1024)
	for {
		n, clientAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			sessionsMu.Lock()
			for _, sess := range sessions {
				_ = sess.stream.Close()
			}
			sessionsMu.Unlock()
			log.Printf("[%s] UDP read error on %s: %v", relay.host, rule.srcPort, err)
			return
		}

		if !relay.active.Load() {
			continue
		}

		sessionKey := clientAddr.String()

		sessionsMu.RLock()
		sess, exists := sessions[sessionKey]
		sessionsMu.RUnlock()

		if !exists {
			stream, err := session.OpenStream()
			if err != nil {
				log.Printf("[%s] Failed to open stream for UDP client %s: %v", relay.host, sessionKey, err)
				continue
			}

			// Send forward header
			header := []byte{UDP_FORWARD}
			portBytes := []byte(rule.targetPort)
			if len(portBytes) > 255 {
				log.Printf("Target port string too long: %s", rule.targetPort)
				_ = stream.Close()
				continue
			}
			header = append(header, byte(len(portBytes)))
			header = append(header, portBytes...)
			if _, err := stream.Write(header); err != nil {
				log.Printf("[%s] Failed to write UDP header: %v", relay.host, err)
				_ = stream.Close()
				continue
			}

			sess = &UDPSession{
				conn:       conn,
				stream:     stream,
				clientAddr: clientAddr,
				lastActive: time.Now(),
			}

			sessionsMu.Lock()
			sessions[sessionKey] = sess
			sessionsMu.Unlock()

			keyCopy := sessionKey
			go func(s *smux.Stream, session *UDPSession, sessKey string) {
				defer s.Close()
				respBuf := make([]byte, 16*1024)
				for {
					lenBuf := make([]byte, 2)
					if _, err := io.ReadFull(s, lenBuf); err != nil {
						sessionsMu.Lock()
						if v, ok := sessions[sessKey]; ok && v == session {
							delete(sessions, sessKey)
						}
						sessionsMu.Unlock()
						return
					}
					length := binary.BigEndian.Uint16(lenBuf)
					if int(length) > len(respBuf) {
						sessionsMu.Lock()
						if v, ok := sessions[sessKey]; ok && v == session {
							delete(sessions, sessKey)
						}
						sessionsMu.Unlock()
						return
					}

					if _, err := io.ReadFull(s, respBuf[:length]); err != nil {
						sessionsMu.Lock()
						if v, ok := sessions[sessKey]; ok && v == session {
							delete(sessions, sessKey)
						}
						sessionsMu.Unlock()
						return
					}

					session.mu.Lock()
					if _, err := session.conn.WriteToUDP(respBuf[:length], session.clientAddr); err != nil {
						// ignore
					}
					session.lastActive = time.Now()
					session.mu.Unlock()
				}
			}(stream, sess, keyCopy)
		}

		sess.mu.Lock()
		sess.lastActive = time.Now()
		lenBuf := make([]byte, 2)
		if n > 65535 {
			sess.mu.Unlock()
			continue
		}
		binary.BigEndian.PutUint16(lenBuf, uint16(n))
		if _, err := sess.stream.Write(lenBuf); err != nil {
			_ = sess.stream.Close()
			deleteSessionSafe(&sessions, &sessionsMu, sessionKey)
			sess.mu.Unlock()
			continue
		}
		if _, err := sess.stream.Write(buf[:n]); err != nil {
			_ = sess.stream.Close()
			deleteSessionSafe(&sessions, &sessionsMu, sessionKey)
			sess.mu.Unlock()
			continue
		}
		sess.mu.Unlock()
	}
}

func deleteSessionSafe(sessions *map[string]*UDPSession, mu *sync.RWMutex, key string) {
	mu.Lock()
	if s, ok := (*sessions)[key]; ok {
		_ = s.stream.Close()
		delete(*sessions, key)
	}
	mu.Unlock()
}

func parseForwardRules(rules string, proto int) []ForwardRule {
	if rules == "" {
		return nil
	}

	var result []ForwardRule
	pairs := strings.Split(rules, ";")
	for _, pair := range pairs {
		parts := strings.Split(pair, ",")
		if len(parts) == 2 {
			result = append(result, ForwardRule{
				srcPort:    strings.TrimSpace(parts[0]),
				targetPort: strings.TrimSpace(parts[1]),
				proto:      proto,
			})
		}
	}
	return result
}
