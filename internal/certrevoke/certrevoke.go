// Package certrevoke refuses client certificates that a revocation list names.
//
// A server that accepts client certificates trusts its CA for as long as each
// certificate lasts; a list lets that trust end sooner. The list must be signed
// by one of the CAs the server trusts for clients: a list nobody here trusts
// could otherwise vouch that nothing is revoked, so it fails the server's
// start rather than quietly checking nothing. Its next-update time is not
// enforced: a list goes stale by missing a revocation, which an older list
// does no worse than none, and a server whose list is late must not lock
// every client out.
package certrevoke

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// MaxSize bounds a list: a few hundred thousand entries.
const MaxSize = 16 << 20

// ErrRevoked is returned for a certificate the list names.
var ErrRevoked = errors.New("the client certificate has been revoked")

// List is one parsed, verified revocation list.
type List struct {
	issuer  []byte
	serials map[string]struct{}
}

// Parse reads a list, PEM or DER, and checks it is signed by one of cas.
func Parse(raw []byte, cas []*x509.Certificate) (*List, error) {
	if len(raw) > MaxSize {
		return nil, fmt.Errorf("crl: %d bytes is more than %d", len(raw), MaxSize)
	}
	der := raw
	if blk, _ := pem.Decode(raw); blk != nil {
		if blk.Type != "X509 CRL" {
			return nil, fmt.Errorf("crl: a PEM %q block, not an X509 CRL", blk.Type)
		}
		der = blk.Bytes
	}
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("crl: %w", err)
	}
	var signer *x509.Certificate
	for _, ca := range cas {
		if bytes.Equal(ca.RawSubject, crl.RawIssuer) && crl.CheckSignatureFrom(ca) == nil {
			signer = ca
			break
		}
	}
	if signer == nil {
		return nil, errors.New("crl: not signed by a CA this server trusts for clients")
	}
	l := &List{issuer: signer.RawSubject, serials: make(map[string]struct{}, len(crl.RevokedCertificateEntries))}
	for _, e := range crl.RevokedCertificateEntries {
		if e.SerialNumber != nil {
			l.serials[string(e.SerialNumber.Bytes())+sign(e.SerialNumber.Sign())] = struct{}{}
		}
	}
	return l, nil
}

func sign(s int) string {
	if s < 0 {
		return "-"
	}
	return ""
}

// Len is how many certificates the list names.
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return len(l.serials)
}

// Check refuses leaf if the list's CA issued it and the list names its serial.
// A nil list refuses nothing.
func (l *List) Check(leaf *x509.Certificate) error {
	if l == nil || leaf == nil || leaf.SerialNumber == nil || !bytes.Equal(leaf.RawIssuer, l.issuer) {
		return nil
	}
	if _, ok := l.serials[string(leaf.SerialNumber.Bytes())+sign(leaf.SerialNumber.Sign())]; ok {
		return ErrRevoked
	}
	return nil
}

// ParseCAs reads every certificate in a PEM bundle, for Parse.
func ParseCAs(bundle []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for rest := bundle; ; {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no certificates in the CA bundle")
	}
	return out, nil
}
