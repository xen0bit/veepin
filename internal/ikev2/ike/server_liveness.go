package ike

import (
	"net"
	"time"

	"github.com/xen0bit/veepin/internal/ikev2/payload"
)

// Server-side liveness (RFC 7296 section 2.4).
//
// A road-warrior client that sleeps, roams off its network or crashes sends no
// Delete. Before this, its IKE SA, its Child SAs, its leased address and its
// session lived until the listener stopped. Now a sweep runs while the server
// serves:
//
//   - An established SA is alive if the peer has been heard from within
//     DPDDelay: an authenticated IKE message (secured.go touches the SA only
//     after decryption) or an authenticated ESP packet on any of its Child SAs
//     (the data path's TunnelStats.LastSeen, which it stamps only after the
//     ICV verified). Nothing a forger can send without the keys counts.
//   - Otherwise the server sends an empty INFORMATIONAL request, the RFC's
//     liveness check, from its own message ID space (SendMsgID), and
//     retransmits it with exponential backoff. Any authenticated message from
//     the peer -- the probe's response, a request of its own, or ESP -- ends
//     the probe.
//   - A peer silent for DPDTimeout once a probe has begun is gone:
//     its Child SAs come out of the data path, its lease goes back to the pool,
//     and its session closes as "unreachable", timed at the last thing heard.
//   - An SA that never established (IKE_SA_INIT or IKE_AUTH abandoned), or one
//     an IKE rekey retired whose peer never sent the Delete, is dropped after
//     HalfOpenTimeout without being probed: it holds no lease, and before this
//     every abandoned IKE_SA_INIT stayed in the table for good.

// Liveness defaults. DPDDelay matches strongSwan's usual dpd_delay; DPDTimeout
// is close to its default retransmission budget (about 165 s), so a client
// and this server reach the same verdict on a dead path at about the same time.
const (
	DefaultDPDDelay        = 30 * time.Second
	DefaultDPDTimeout      = 150 * time.Second
	DefaultHalfOpenTimeout = 30 * time.Second

	dpdMaxBackoff = 30 * time.Second
)

// dpdProbe is an outstanding liveness request.
type dpdProbe struct {
	msgID   uint32
	pkts    [][]byte  // the sealed request, resent as is: a retransmission is the same message
	started time.Time // the first send
	next    time.Time // when to resend
	backoff time.Duration
}

// livenessTick is how often the sweep runs: often enough to notice DPDDelay
// and HalfOpenTimeout to within a quarter of the shorter, never busier than
// 50 ms or lazier than 5 s.
func (s *Server) livenessTick() time.Duration {
	d := s.cfg.HalfOpenTimeout
	if s.cfg.DPDDelay > 0 && s.cfg.DPDDelay < d {
		d = s.cfg.DPDDelay
	}
	return min(max(d/4, 50*time.Millisecond), 5*time.Second)
}

// runLiveness sweeps until stop closes.
func (s *Server) runLiveness(stop <-chan struct{}) {
	t := time.NewTicker(s.livenessTick())
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case now := <-t.C:
			s.sweepLiveness(now)
		}
	}
}

// sweepLiveness runs one pass. It takes the registry lock only to copy the
// SAs out, then each sa.mu alone, the order Peers documents: handleSecured
// holds sa.mu and then takes s.mu in deleteSA.
func (s *Server) sweepLiveness(now time.Time) {
	s.mu.RLock()
	sas := make([]*IKESA, 0, len(s.byRSPI))
	for _, sa := range s.byRSPI {
		sas = append(sas, sa)
	}
	s.mu.RUnlock()
	for _, sa := range sas {
		sa.mu.Lock()
		s.checkLiveness(sa, now)
		sa.mu.Unlock()
	}
}

// lastHeard is the latest authenticated sign of life from sa's peer: an IKE
// message or ESP on one of its Child SAs. sa.mu must be held.
func (s *Server) lastHeard(sa *IKESA) time.Time {
	heard := sa.lastSeen
	if traffic, ok := s.cfg.DataPath.(ChildTraffic); ok {
		for spi := range sa.Children {
			if st, ok := traffic.ChildTraffic(spi); ok && st.LastSeen.After(heard) {
				heard = st.LastSeen
			}
		}
	}
	return heard
}

// checkLiveness probes, retransmits to or ends one SA. sa.mu must be held.
func (s *Server) checkLiveness(sa *IKESA, now time.Time) {
	switch sa.State {
	case StateClosed:
		return
	case StateEstablished:
	default:
		if now.Sub(sa.lastSeen) >= s.cfg.HalfOpenTimeout {
			s.endSA(sa, "unreachable", sa.lastSeen)
			s.log.Printf("ikev2: dropped an IKE SA in state %s from %s, silent for %s",
				sa.State, sa.RemoteAddr, now.Sub(sa.lastSeen).Round(time.Second))
		}
		return
	}
	if s.cfg.DPDDelay <= 0 {
		return
	}
	heard := s.lastHeard(sa)
	if p := sa.dpd; p != nil {
		// The request stays outstanding until its response arrives, even if the
		// peer shows life some other way: with a window of one (RFC 7296
		// section 2.3) the next request may not use another message ID until
		// this one is answered. Life seen meanwhile only defers the verdict.
		since := p.started
		if heard.After(since) {
			since = heard
		}
		if now.Sub(since) >= s.cfg.DPDTimeout {
			s.log.Printf("ikev2: peer %s (%s) silent for %s through liveness checks; ending its IKE SA",
				sa.RemoteAddr, peerIDString(sa.PeerID), now.Sub(since).Round(time.Second))
			s.endSA(sa, "unreachable", heard)
			return
		}
		if !now.Before(p.next) {
			for _, pkt := range p.pkts {
				s.send(pkt, sa.RemoteAddr, sa.OnPort4500)
			}
			p.backoff = min(2*p.backoff, dpdMaxBackoff)
			p.next = now.Add(p.backoff)
		}
		return
	}
	if now.Sub(heard) < s.cfg.DPDDelay {
		return
	}
	s.startProbe(sa, now)
}

// startProbe seals and sends an empty INFORMATIONAL request. sa.mu must be held.
func (s *Server) startProbe(sa *IKESA, now time.Time) {
	hdr := payload.Header{
		InitiatorSPI: sa.InitiatorSPI,
		ResponderSPI: sa.ResponderSPI,
		ExchangeType: payload.INFORMATIONAL,
		MessageID:    sa.SendMsgID, // no I flag: we are the original responder; no R flag: a request
	}
	pkts, err := sealMaybeFragment(hdr, sa.Suite, sa.Keys, sa.dirForOutbound(), payload.NoNextPayload, nil, false)
	if err != nil {
		s.log.Warnf("ikev2: build liveness check: %v", err)
		return
	}
	backoff := min(max(s.cfg.DPDTimeout/16, 50*time.Millisecond), dpdMaxBackoff)
	sa.dpd = &dpdProbe{msgID: sa.SendMsgID, pkts: pkts, started: now, next: now.Add(backoff), backoff: backoff}
	for _, pkt := range pkts {
		s.send(pkt, sa.RemoteAddr, sa.OnPort4500)
	}
}

// handleResponse takes a response to a request this server sent. The only one
// it sends is the liveness check, so anything else is dropped. Like a request,
// a response counts only once it decrypts under the SA's keys.
func (s *Server) handleResponse(pkt []byte, hdr payload.Header, remote *net.UDPAddr, on4500 bool) {
	if hdr.ExchangeType != payload.INFORMATIONAL {
		return
	}
	sa := s.lookupByRSPI(hdr.ResponderSPI)
	if sa == nil {
		return
	}
	sa.mu.Lock()
	defer sa.mu.Unlock()
	if sa.dpd == nil || hdr.MessageID != sa.dpd.msgID || sa.State != StateEstablished {
		return
	}
	msg, err := payload.ParseMessage(pkt)
	if err != nil {
		return
	}
	skPay := msg.Find(payload.TypeSK)
	if skPay == nil {
		return
	}
	if _, _, err := decryptSK(pkt, hdr, *skPay, sa.Suite, sa.Keys, sa.dirForInbound()); err != nil {
		s.log.Warnf("ikev2: liveness response from %s failed to decrypt: %v", remote, err)
		return
	}
	sa.touch()
	if on4500 && !sa.OnPort4500 {
		sa.OnPort4500 = true
	}
	sa.RemoteAddr = remote
	sa.SendMsgID = sa.dpd.msgID + 1
	sa.dpd = nil
}

// endSession ends session id from outside: the IKE SA holding it now (a rekey
// moves the session to its successor) is torn down as endSA does.
func (s *Server) endSession(id uint64) {
	s.mu.Lock()
	sas := make([]*IKESA, 0, len(s.byRSPI))
	for _, sa := range s.byRSPI {
		sas = append(sas, sa)
	}
	s.mu.Unlock()
	for _, sa := range sas {
		sa.mu.Lock()
		if sa.session == id {
			s.endSA(sa, "kicked", time.Time{})
			sa.mu.Unlock()
			return
		}
		sa.mu.Unlock()
	}
}

// endSA tears an SA down without the peer: its Child SAs leave the data path,
// its lease returns to the pool, and its session closes with reason, at at.
// sa.mu must be held.
func (s *Server) endSA(sa *IKESA, reason string, at time.Time) {
	sa.State = StateClosed
	sa.dpd = nil
	if s.cfg.DataPath != nil {
		for _, c := range sa.Children {
			s.cfg.DataPath.RemoveChild(sa, c)
		}
	}
	s.removeSA(sa, reason, at)
}
