// Package softether implements the SoftEther VPN native protocol (SE-VPN):
// Ethernet frames over TLS, using the SoftEther PACK serialisation for the
// control exchange. SoftEther's UDP acceleration is NOT implemented -- the data
// path is TLS only, and so carries TCP's head-of-line blocking.
//
// This is one of veepin's two layer-2 (TAP-mode) protocols, alongside l2tpv3:
// it requires a TAP device rather than the TUN interface most protocols use.
// Note that the frames are switched between connected clients only -- nothing
// yet bridges them to the host TAP, so l2tpv3 is the one with a working
// layer-2 data path. See internal/softether/README.md for the full caveats.
package softether

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xen0bit/veepin/client"
	"github.com/xen0bit/veepin/dataplane"
	"github.com/xen0bit/veepin/internal/pqpolicy"
	"github.com/xen0bit/veepin/internal/softether"
	"github.com/xen0bit/veepin/internal/userdb"
	"github.com/xen0bit/veepin/internal/vlog"
)

// Opt* constants for CLI option parsing.
const (
	OptServer   = "server"
	OptPort     = "port"
	OptUser     = "user"
	OptPassword = "password"
	OptHub      = "hub"
	OptTUN      = "tun"
	OptInsecure = "insecure"
	OptCA       = "ca"    // PEM bundle to verify the gateway against
	OptShape    = "shape" // per-flow upstream shaping budget in bytes (0 = off)
)

// Frame geometry for shaping. SoftEther carries Ethernet, so the shaper's
// target is a frame length: the tunnel's inner IP MTU plus the 14-octet
// Ethernet header the frame already carries.
const (
	tunnelMTU    = 1500
	ethHeaderLen = 14

	OptServerListen = "listen"
	OptServerPort   = "port"
	OptServerCert   = "cert"
	OptServerKey    = "key"
	OptServerPool   = "pool"
	OptServerUser   = "user"
	OptServerPass   = "pass"
	OptServerUsers  = "users-file"
	OptServerTUN    = "tun"
	OptServerShape  = "shape" // per-flow downstream shaping budget in bytes (0 = off)
)

// Config configures the SoftEther VPN client.
type Config struct {
	Server   string // gateway host or IP
	Port     int    // gateway port (default 443)
	User     string // username (required)
	Password string // password (required)
	Hub      string // virtual hub name (default "VPN")
	TUNName  string // TAP interface name

	// InsecureSkipVerify disables gateway certificate verification. Needed for
	// the self-signed certificates SoftEther ships with by default, and a
	// downgrade to unauthenticated transport wherever it is set.
	InsecureSkipVerify bool
	// RootCAs verifies the gateway instead of the system's roots, when set.
	RootCAs *x509.CertPool

	// Shape pads the first N bytes of each inner flow out towards the frame
	// MTU, so the size pattern of an inner handshake does not survive
	// encapsulation. 0 is off, which is the default. See
	// doc/traffic-shaping.md.
	Shape int

	// PostQuantumOnly requires a post-quantum key exchange and ML-DSA
	// authentication, refusing anything less rather than negotiating down. It is
	// what the pq-softether registry name sets; see internal/pqpolicy for the
	// contract and doc/pq-variants-plan.md for why it is a name rather than a
	// flag.
	PostQuantumOnly bool
}

// Session wraps a client connection.
type Session struct {
	cs  frameConn
	tap io.ReadWriteCloser

	// done is closed by Close, so the two pump goroutines stop rather than
	// logging a read error against a device that is going away on purpose.
	done      chan struct{}
	closeOnce sync.Once

	// drops counts inbound frames the TAP refused.
	drops atomic.Uint64
}

// frameConn is the session's side of the TLS connection: what pump and Close
// need of a *softether.ClientSession, so a test can stand in for it.
type frameConn interface {
	ReadFrame() ([]byte, error)
	WriteFrame([]byte) error
	Close() error
}

// Drops reports how many inbound frames the TAP refused.
func (s *Session) Drops() uint64 { return s.drops.Load() }

// pump moves Ethernet frames between the TAP and the TLS session, in both
// directions, for the tunnel's lifetime.
//
// This did not exist. Dial opened a TAP, returned it in the Result, and started
// nothing -- so every SoftEther tunnel came up, authenticated, reported an
// interface, and carried no traffic at all. It is why every cell in the interop
// matrix's SoftEther row is a dash, and reading that row as "the cells have not
// been built yet" is what kept it hidden.
//
// Two goroutines rather than one, because both directions block: a TAP read
// waits for the host to send something and a frame read waits for the peer, and
// neither can be polled from the other's loop without one starving the other.
//
// This is deliberately not dataplane.Pump. The pump routes layer-3 packets to a
// tunnel by inner destination address, and there is nothing to route here: every
// frame goes to the one session, and the switching happens at the far end. A
// pump with one route and no demux would be more machinery describing less.
func (s *Session) pump() {
	// TAP -> tunnel.
	go func() {
		buf := make([]byte, softether.MaxFrameSize)
		for {
			n, err := s.tap.Read(buf)
			if err != nil {
				s.stop()
				return
			}
			if n == 0 {
				continue
			}
			if err := s.cs.WriteFrame(buf[:n]); err != nil {
				s.stop()
				return
			}
		}
	}()
	// Tunnel -> TAP.
	go func() {
		for {
			frame, err := s.cs.ReadFrame()
			if err != nil {
				s.stop()
				return
			}
			if len(frame) == 0 {
				continue
			}
			// A frame the TAP will not take is a dropped frame, not a dead
			// tunnel. Dial configures nothing on the host, so the TAP exists
			// but is still down until the caller brings it up, and Linux
			// answers a write to a down TAP with EIO. The server floods the
			// segment's broadcasts to every port, so a frame arriving in that
			// window is routine: ending the session over it is what made the
			// interop cells' tap0 vanish just after "tunnel up". AnyConnect's
			// client learned the same lesson (internal/anyconnect, noteDrop).
			// A carrier that fails still ends the session, through ReadFrame.
			if _, err := s.tap.Write(frame); err != nil {
				s.drops.Add(1)
				continue
			}
		}
	}()
}

// stop closes done exactly once, whichever direction notices first.
func (s *Session) stop() { s.closeOnce.Do(func() { close(s.done) }) }

// Dial connects to a SoftEther VPN server.
func Dial(ctx context.Context, cfg Config) (*Session, client.Result, error) {
	if cfg.Server == "" {
		return nil, client.Result{}, fmt.Errorf("softether: server is required")
	}
	if cfg.User == "" {
		return nil, client.Result{}, fmt.Errorf("softether: user is required")
	}
	port := cfg.Port
	if port == 0 {
		port = 443
	}
	hub := cfg.Hub
	if hub == "" {
		hub = "VPN"
	}

	// Verify the gateway's certificate by default. SoftEther deployments often
	// use a self-signed certificate, so InsecureSkipVerify has to be reachable —
	// but it is opt-in and named, not the silent default it was.
	tlsCfg := &tls.Config{ServerName: cfg.Server, InsecureSkipVerify: cfg.InsecureSkipVerify, RootCAs: cfg.RootCAs} //nolint:gosec // gated on an explicit opt-in
	if cfg.PostQuantumOnly {
		pqpolicy.HardenTLS(tlsCfg)
	}
	addr := net.JoinHostPort(cfg.Server, strconv.Itoa(port))

	cs, err := softether.Connect(addr, tlsCfg, cfg.User, cfg.Password, hub)
	if err != nil {
		// A refused login has to reach the caller as client.ErrAuth. SoftEther
		// VPN Server locks an account out after a run of failures, so a retry
		// loop through a wrong password is the one case where waiting and
		// trying again makes the situation worse rather than merely slower.
		return nil, client.Result{}, client.WrapAuth(
			fmt.Errorf("softether: connect: %w", err), softether.ErrAuth)
	}

	if cfg.Shape > 0 {
		// The frame MTU, Ethernet header included: this is a layer-2 carrier,
		// so the target the shaper pads towards is a frame length rather than
		// an IP packet length.
		cs.SetShaper(dataplane.NewShaper(dataplane.ShapeConfig{Bytes: cfg.Shape}), tunnelMTU+ethHeaderLen)
	}

	tap, err := dataplane.OpenTAP(cfg.TUNName)
	if err != nil {
		cs.Close()
		return nil, client.Result{}, err
	}

	sess := &Session{cs: cs, tap: tap, done: make(chan struct{})}
	sess.pump()
	res := client.Result{
		TUNName: tap.Name(),
		Layer2:  true,
		MTU:     1500,
	}
	// A veepin server names the address it gave the session; a real one
	// leaves it to DHCP inside the segment.
	if ip := cs.AssignedIP().To4(); ip != nil {
		res.AssignedIP, res.Netmask = ip, net.IPv4(255, 255, 255, 0)
	}
	return sess, res, nil
}

// Wait blocks until the tunnel ends: either the caller cancels, or a pump
// direction fails, which is how a dropped TLS connection now surfaces. Before
// the pump existed nothing here could ever notice a dead peer, so Wait only
// returned when the caller gave up -- and the reconnection loop had nothing to
// react to.
func (s *Session) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return fmt.Errorf("softether: the tunnel data path stopped")
	}
}

// Close tears down the session.
func (s *Session) Close() error {
	s.stop()
	csErr := s.cs.Close()
	tapErr := s.tap.Close()
	if csErr != nil {
		return csErr
	}
	return tapErr
}

type dialer struct{ cfg Config }

func (d dialer) Dial(ctx context.Context) (client.Session, client.Result, error) {
	return Dial(ctx, d.cfg)
}

func parseOptions(opts map[string]string) (client.Dialer, error) {
	var cfg Config
	cfg.Server = opts[OptServer]
	cfg.User = opts[OptUser]
	cfg.Password = opts[OptPassword]
	cfg.Hub = opts[OptHub]
	cfg.TUNName = opts[OptTUN]
	cfg.InsecureSkipVerify = opts[OptInsecure] == "true"
	if path := opts[OptCA]; path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("softether: reading CA %q: %w", path, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("softether: CA %q contains no certificates", path)
		}
		cfg.RootCAs = pool
	}
	cfg.PostQuantumOnly = pqpolicy.Requested(opts)
	if v := opts[OptShape]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("softether: invalid %s %q", OptShape, v)
		}
		cfg.Shape = n
	}
	if p := opts[OptPort]; p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("softether: bad %s %q: %w", OptPort, p, err)
		}
		cfg.Port = n
	}
	return dialer{cfg: cfg}, nil
}

func init() {
	client.Register("softether", parseOptions)
}

// Server is a SoftEther VPN server.
type Server struct {
	// SessionHub makes the server a client.SessionReporter: a session opens
	// once a login proved its password, with the address it was given.
	client.SessionHub

	tap        *dataplane.TUN
	server     *softether.Server
	ln         net.Listener
	tlsCfg     *tls.Config
	listenIP   string
	listenPort int
	log        *vlog.Logger
	closed     chan struct{}
}

// pumpTAP puts the server's own interface on the switch and feeds it.
//
// Like the client's pump, this did not exist: the TAP was opened, named and
// closed, and no frame ever crossed it. AttachLocal makes it an ordinary bridge
// port -- learned, flooded to and excluded as a source exactly like a client's
// -- so a host on the server's segment and a connected client can reach each
// other, which is what a layer-2 VPN is for.
//
// The read loop runs until the TAP is closed, which Close does.
func (s *Server) pumpTAP() {
	if ifc, err := net.InterfaceByName(s.tap.Name()); err == nil && len(ifc.HardwareAddr) == 6 {
		s.server.SetLocalMAC(softether.MACAddr(ifc.HardwareAddr))
	}
	s.server.AttachLocal(func(frame []byte) error {
		_, err := s.tap.Write(frame)
		return err
	})
	go func() {
		defer s.server.DetachLocal()
		buf := make([]byte, softether.MaxFrameSize)
		for {
			n, err := s.tap.Read(buf)
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			s.server.InjectLocal(buf[:n])
		}
	}()
}

// ServerConfig configures the SoftEther VPN server.
type ServerConfig struct {
	Listen string // local IP to bind (default 0.0.0.0)
	Port   int    // TLS port (default 443)
	Cert   string // path to TLS cert PEM
	Key    string // path to TLS key PEM
	Pool   string // address pool CIDR
	User   string // username (this or Users is required)
	Pass   string // password
	// Users is a users file (internal/userdb), in plaintext: SoftEther's
	// challenge is computed from the password, so a hash can't answer it.
	Users   string
	TUNName string // TAP interface name
	// Shape pads the first N bytes of each inner flow out towards the frame
	// MTU. 0 is off, which is the default.
	Shape  int
	Logger *slog.Logger

	// PostQuantumOnly requires a post-quantum key exchange and ML-DSA
	// authentication, refusing anything less rather than negotiating down. It is
	// what the pq-softether registry name sets; see internal/pqpolicy for the
	// contract and doc/pq-variants-plan.md for why it is a name rather than a
	// flag.
	PostQuantumOnly bool
}

// NewServer creates a SoftEther VPN server.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.User == "" && cfg.Users == "" {
		return nil, fmt.Errorf("softether: server user or users-file is required")
	}
	if cfg.User != "" && cfg.Pass == "" {
		return nil, fmt.Errorf("softether: server pass is required")
	}
	users, err := userdb.Resolve(userdb.NeedsPlaintext, cfg.Users, cfg.User, cfg.Pass)
	if err != nil {
		return nil, fmt.Errorf("softether: %w", err)
	}
	if cfg.Cert == "" || cfg.Key == "" {
		return nil, fmt.Errorf("softether: cert and key are required")
	}
	cert, err := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
	if err != nil {
		return nil, fmt.Errorf("softether: load cert: %w", err)
	}
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	if cfg.PostQuantumOnly {
		// Before the TAP is opened and before anything binds.
		if err := pqpolicy.CheckCredential(cert); err != nil {
			return nil, err
		}
		pqpolicy.HardenTLS(tlsCfg)
	}

	tap, err := dataplane.OpenTAP(cfg.TUNName)
	if err != nil {
		return nil, err
	}

	bridge := softether.NewBridge(softether.DefaultAgeTime)
	gatewayMAC := softether.MACAddr{0x00, 0x0c, 0x29, 0x01, 0x02, 0x03}
	gatewayIP := net.ParseIP("10.70.0.1")

	srv := softether.NewServer(tlsCfg, bridge, gatewayMAC, gatewayIP,
		func(u string) (string, bool) { p, ok := users[u]; return p, ok })

	logger := vlog.From(cfg.Logger)
	if cfg.Logger == nil {
		logger = vlog.Text(os.Stderr)
	}
	srv.SetLogger(logger.Printf)
	out := &Server{}
	srv.SetSessionHooks(func(user string, ip net.IP, remote net.Addr, end func()) uint64 {
		id := out.OpenSession(client.SessionEvent{User: user, Auth: "password", Addrs: client.HostPrefixes(ip), Outer: client.OuterOf(remote)})
		out.SetSessionEnder(id, end)
		return id
	}, func(id uint64) { out.CloseSession(id, "disconnected", time.Time{}) })

	if cfg.Shape > 0 {
		srv.SetShaper(dataplane.NewShaper(dataplane.ShapeConfig{Bytes: cfg.Shape}), tunnelMTU+ethHeaderLen)
	}

	listenIP := cfg.Listen
	if listenIP == "" {
		listenIP = "0.0.0.0"
	}
	port := cfg.Port
	if port == 0 {
		port = softether.DefaultPort
	}
	out.tap, out.server, out.tlsCfg = tap, srv, tlsCfg
	out.listenIP, out.listenPort, out.log, out.closed = listenIP, port, logger, make(chan struct{})
	return out, nil
}

// ListenAndServe binds the TLS listener and starts serving. Per the contract in
// client/client.go, NewServer opened the TAP and validated; the socket is bound
// only here.
func (s *Server) ListenAndServe() error {
	ln, err := client.ListenTLS(net.JoinHostPort(s.listenIP, strconv.Itoa(s.listenPort)), s.tlsCfg)
	if err != nil {
		return fmt.Errorf("softether: listen: %w", err)
	}
	s.ln = ln
	defer ln.Close()

	s.pumpTAP()
	s.log.Printf("softether: listening on %s", ln.Addr())
	err = s.server.Serve(ln)
	close(s.closed)
	return err
}

// Close shuts down the server.
func (s *Server) Close() error {
	s.CloseAllSessions("shutdown") // before the connections close, which would say "disconnected"
	s.server.Close()
	if s.ln != nil {
		s.ln.Close()
	}
	return s.tap.Close()
}

// Abandon implements client.AbandonableServer. It closes the TAP directly, so
// an abandoned listener's packet pump unparks and its descriptor is released
// even though Close never returned. See client.AbandonableServer for why this
// is not simply Close.
//
// The TAP is set in NewServer and never reassigned, so this reads it without
// the lock Close takes -- deliberately, because a wedged Close may be holding
// that lock, and waiting on it here would reproduce the very stall this is the
// escape from.
func (s *Server) Abandon() { s.tap.Close() }

// Server implements client.AbandonableServer, so the supervisor can take its
// descriptors back when Close overruns. Asserted here because the interface is
// found by type assertion at the one call site: without this, a renamed or
// re-signatured Abandon compiles fine and the assertion silently starts failing,
// which reads as the leak coming back.
var _ client.AbandonableServer = (*Server)(nil)

// TUNName returns the TAP interface name.
func (s *Server) TUNName() string { return s.tap.Name() }

// Gateway returns the server's tunnel address.
func (s *Server) Gateway() net.IP { return net.ParseIP("10.70.0.1") }

// Network returns the tunnel subnet.
func (s *Server) Network() *net.IPNet {
	_, n, _ := net.ParseCIDR("10.70.0.0/24")
	return n
}

func parseServerOptions(opts map[string]string) (client.Server, error) {
	sc := ServerConfig{
		Listen:  opts[OptServerListen],
		User:    opts[OptServerUser],
		Pass:    opts[OptServerPass],
		Users:   opts[OptServerUsers],
		Cert:    opts[OptServerCert],
		Key:     opts[OptServerKey],
		Pool:    opts[OptServerPool],
		TUNName: opts[OptServerTUN],

		PostQuantumOnly: pqpolicy.Requested(opts),
	}
	if v := opts[OptServerShape]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("softether: invalid %s %q", OptServerShape, v)
		}
		sc.Shape = n
	}
	if p := opts[OptServerPort]; p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("softether: bad %s %q: %w", OptServerPort, p, err)
		}
		sc.Port = n
	}
	return NewServer(sc)
}

func init() {
	client.RegisterServer("softether", parseServerOptions)
	client.RegisterServerOpts("softether", []client.OptSpec{
		{Key: OptServerCert, Kind: client.OptFilePath, Required: true, Generate: "tls", Help: "path to TLS certificate PEM"},
		{Key: OptServerKey, Kind: client.OptFilePath, Required: true, Secret: true, Generate: "tls", Help: "path to TLS private key PEM"},
		{Key: OptServerUser, Kind: client.OptStr, Help: "username to accept; the one-user shorthand for users-file, and one of the two is required"},
		{Key: OptServerPass, Kind: client.OptStr, Secret: true, Help: "password to accept"},
		{Key: OptServerUsers, Kind: client.OptFilePath, Secret: true, Help: "file of user:password lines, in plaintext (SoftEther's challenge needs the password itself)"},
		{Key: OptServerTUN, Kind: client.OptStr, Help: "TAP interface name (empty = kernel picks)"},
		{Key: OptServerPool, Kind: client.OptCIDR, Default: "10.70.0.0/24", Help: "address pool (default 10.70.0.0/24)"},
		{Key: OptServerListen, Kind: client.OptStr, Default: "0.0.0.0", Help: "local IP to bind the TLS listener on (default 0.0.0.0)"},
		{Key: OptServerPort, Kind: client.OptInt, Default: "443", Help: "TLS port to listen on (default 443)"},
		client.ShapeOpt(OptServerShape, "downstream"),
	})
}
