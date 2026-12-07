package ike

import (
	"context"

	"github.com/xen0bit/veepin/internal/ikev2/payload"
)

// Client liveness (RFC 7296 dead-peer detection). After the handshake the data
// path owns the socket's reads, so the client can no longer read IKE responses
// inline. Attach switches the client into a mode where the data path delivers
// received IKE datagrams via Deliver and the control exchanges below read them
// from an inbox channel. A dead peer is detected by SendDPD: an empty
// INFORMATIONAL request that a live responder must answer (RFC 7296 section
// 2.4). Higher layers turn a run of unanswered probes into a torn-down tunnel.

// Attach puts the client into post-handshake control mode: control exchanges
// (DPD, rekey) now read the datagrams the data path feeds in through Deliver
// rather than reading the socket, which the data path now owns. It is called
// once, after Connect, before the caller starts pumping the data path.
func (c *Client) Attach() {
	c.inbox = make(chan []byte, 32)
	c.attached.Store(true)
}

// Deliver hands one received IKE datagram (the message bytes, the non-ESP
// marker already stripped) to whichever control exchange is awaiting a
// response. It never blocks: if no exchange is waiting the datagram is dropped,
// which is correct — an unmatched IKE message post-handshake is a retransmit or
// an unsolicited notify we do not act on. Safe to call from the data-path read
// loop.
func (c *Client) Deliver(pkt []byte) {
	if !c.attached.Load() {
		return
	}
	// A request from the server is not the response an exchange is waiting
	// for, though it decrypts under the same keys: taken as one, it would
	// "answer" our request, advance sendMsgID past a request the server never
	// answered, and leave every later exchange (rekey included) with a message
	// ID the server refuses.
	if hdr, err := payload.ParseHeader(pkt); err != nil || !hdr.IsResponse() {
		if err == nil {
			c.answerPeerRequest(pkt, hdr)
		}
		return
	}
	select {
	case c.inbox <- pkt:
	default:
	}
}

// recvControl reads one delivered datagram, honouring ctx's deadline. It is the
// attached-mode counterpart of readMessage.
func (c *Client) recvControl(ctx context.Context) func() ([]byte, error) {
	return func() ([]byte, error) {
		select {
		case pkt := <-c.inbox:
			return pkt, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// SendDPD runs one dead-peer-detection exchange: an empty INFORMATIONAL request
// the responder must answer with an (empty) INFORMATIONAL response. It returns
// nil only if a well-formed response arrived before ctx expired. The exchange
// is serialized with roam and rekey via exchMu so message IDs never interleave.
//
// It requires Attach to have been called; before that the data path is not yet
// reading the socket and a caller should use the handshake path instead.
func (c *Client) SendDPD(ctx context.Context) error {
	c.exchMu.Lock()
	defer c.exchMu.Unlock()

	if !c.attached.Load() {
		return errNotAttached
	}

	msgID := c.sendMsgID
	pkts, err := c.seal(payload.INFORMATIONAL, msgID, payload.NoNextPayload, nil)
	if err != nil {
		return err
	}
	if err := c.writeIKEAll(pkts); err != nil {
		return err
	}
	// The response is an empty (but encrypted) INFORMATIONAL: recvInnersFrom
	// decrypts and returns an empty payload list, or surfaces an error notify.
	if _, err := c.recvInnersFrom(c.recvControl(ctx)); err != nil {
		return err
	}
	c.sendMsgID = msgID + 1
	return nil
}

// answerPeerRequest answers the server's liveness check (RFC 7296 section 2.4:
// an empty INFORMATIONAL request, which a live peer must answer). A server that
// gets no answer counts the client as gone and ends its IKE SA, so a client
// that ignores these is cut off whenever its tunnel is idle. Other requests
// from the server are dropped, as before.
//
// It runs on the data path's read loop and must not block: if an exchange of
// our own holds exchMu, the request is dropped, since that exchange is already
// showing the server we are alive and the server retransmits. Holding exchMu
// also keeps the SA's keys and SPIs still while we read them (RekeyIKE swaps
// them under it).
func (c *Client) answerPeerRequest(pkt []byte, hdr payload.Header) {
	if hdr.ExchangeType != payload.INFORMATIONAL || hdr.Flags&payload.FlagInitiator != 0 {
		return
	}
	if !c.exchMu.TryLock() {
		return
	}
	defer c.exchMu.Unlock()
	if hdr.InitiatorSPI != c.spiI || hdr.ResponderSPI != c.spiR {
		return
	}
	if c.peerResp != nil && hdr.MessageID+1 == c.peerMsgID {
		_ = c.writeIKEAll(c.peerResp) // our answer was lost: the same answer again
		return
	}
	if hdr.MessageID != c.peerMsgID {
		return
	}
	msg, err := payload.ParseMessage(pkt)
	if err != nil {
		return
	}
	sk := msg.Find(payload.TypeSK)
	if sk == nil {
		return
	}
	first, inner, err := decryptSK(pkt, hdr, *sk, c.suite, c.keys, dirResponderToInitiator)
	if err != nil || first != payload.NoNextPayload || len(inner) != 0 {
		return // forged, or a request we don't act on
	}
	resp := payload.Header{
		InitiatorSPI: c.spiI, ResponderSPI: c.spiR, Version: 0x20,
		ExchangeType: payload.INFORMATIONAL, Flags: payload.FlagInitiator | payload.FlagResponse,
		MessageID: hdr.MessageID,
	}
	pkts, err := sealMaybeFragment(resp, c.suite, c.keys, dirInitiatorToResponder, payload.NoNextPayload, nil, false)
	if err != nil {
		return
	}
	if c.writeIKEAll(pkts) == nil {
		c.peerMsgID, c.peerResp = hdr.MessageID+1, pkts
	}
}
