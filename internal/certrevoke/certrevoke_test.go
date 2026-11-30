package certrevoke

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t testing.TB, name string) ca {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return ca{c, k}
}

func (c ca) leaf(t testing.TB, serial int64) *x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "box@client"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &k.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := x509.ParseCertificate(der)
	return l
}

func (c ca) crl(t testing.TB, serials ...int64) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range serials {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: big.NewInt(s), RevocationTime: time.Now()})
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
		ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Minute), RevokedCertificateEntries: entries}, c.cert, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
}

func TestRefusesWhatTheListNames(t *testing.T) {
	a := newCA(t, "clients")
	l, err := Parse(a.crl(t, 7, 9), []*x509.Certificate{a.cert})
	if err != nil {
		t.Fatal(err)
	}
	if l.Len() != 2 {
		t.Fatalf("Len %d", l.Len())
	}
	if err := l.Check(a.leaf(t, 7)); !errors.Is(err, ErrRevoked) {
		t.Errorf("serial 7: %v", err)
	}
	if err := l.Check(a.leaf(t, 8)); err != nil {
		t.Errorf("serial 8: %v", err)
	}
	// The same serial from another CA is another certificate.
	b := newCA(t, "others")
	if err := l.Check(b.leaf(t, 7)); err != nil {
		t.Errorf("another CA's serial 7: %v", err)
	}
	var none *List
	if err := none.Check(a.leaf(t, 7)); err != nil {
		t.Errorf("no list: %v", err)
	}
}

// A list goes stale by missing a revocation; an old one locks nobody out.
func TestAStaleListStillApplies(t *testing.T) {
	a := newCA(t, "clients")
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
		ThisUpdate: time.Now().Add(-48 * time.Hour), NextUpdate: time.Now().Add(-24 * time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(3), RevocationTime: time.Now()}}}, a.cert, a.key)
	if err != nil {
		t.Fatal(err)
	}
	l, err := Parse(der, []*x509.Certificate{a.cert})
	if err != nil {
		t.Fatal(err)
	}
	if l.Check(a.leaf(t, 3)) == nil || l.Check(a.leaf(t, 4)) != nil {
		t.Error("a stale list should still refuse what it names, and only that")
	}
}

func TestRefusesAListNoTrustedCASigned(t *testing.T) {
	a, b := newCA(t, "clients"), newCA(t, "clients")
	if _, err := Parse(b.crl(t, 1), []*x509.Certificate{a.cert}); err == nil {
		t.Error("a list signed by an untrusted CA with the same name was accepted")
	}
	if _, err := Parse([]byte("not a list"), []*x509.Certificate{a.cert}); err == nil {
		t.Error("garbage parsed")
	}
	if _, err := Parse(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw}), []*x509.Certificate{a.cert}); err == nil {
		t.Error("a certificate parsed as a list")
	}
	if _, err := Parse(make([]byte, MaxSize+1), []*x509.Certificate{a.cert}); err == nil {
		t.Error("an oversized list parsed")
	}
}

func TestParseCAs(t *testing.T) {
	a, b := newCA(t, "a"), newCA(t, "b")
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b.cert.Raw})...)
	cas, err := ParseCAs(bundle)
	if err != nil || len(cas) != 2 {
		t.Fatalf("%d, %v", len(cas), err)
	}
	if _, err := Parse(b.crl(t, 1), cas); err != nil {
		t.Errorf("the second CA's list: %v", err)
	}
	if _, err := ParseCAs([]byte("nothing")); err == nil {
		t.Error("an empty bundle parsed")
	}
}

func FuzzParse(f *testing.F) {
	a := newCA(f, "clients")
	f.Add(a.crl(f, 1, 2, 3))
	f.Add([]byte("-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		l, err := Parse(raw, []*x509.Certificate{a.cert})
		if err == nil {
			_ = l.Check(a.cert)
		}
	})
}
