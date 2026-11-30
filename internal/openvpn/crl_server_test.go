package openvpn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// TestServerRefusesARevokedClientCertificate: with crl-verify, the server's
// handshake refuses a client certificate the CA's list names, and still takes
// one it doesn't. A list some other CA signed fails the server's start.
func TestServerRefusesARevokedClientCertificate(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "crl test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	leaf := func(serial int64, cn string, eku x509.ExtKeyUsage) tls.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			DNSNames: []string{cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}}, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}
	srv := leaf(2, "server.example.com", x509.ExtKeyUsageServerAuth)
	keyDER, _ := x509.MarshalECPrivateKey(srv.PrivateKey.(*ecdsa.PrivateKey))
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate[0]})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now(),
		NextUpdate: time.Now().Add(time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(66), RevocationTime: time.Now()}}}, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := serverTLSConfig(&ServerConfig{CA: caPEM, Cert: certPEM, Key: keyPEM, CRL: pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER})})
	if err != nil {
		t.Fatal(err)
	}

	handshake := func(cert tls.Certificate) error {
		c, s := net.Pipe()
		defer c.Close()
		defer s.Close()
		serverErr := make(chan error, 1)
		go func() { serverErr <- tls.Server(s, cfg).Handshake(); s.Close() }()
		cli := tls.Client(c, &tls.Config{Certificates: []tls.Certificate{cert}, RootCAs: pool, ServerName: "server.example.com"})
		// The pipe is unbuffered: keep reading, so the server's alert has
		// somewhere to go.
		go func() { _ = cli.Handshake(); _, _ = cli.Read(make([]byte, 1)) }()
		select {
		case err := <-serverErr:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("the server's handshake hung")
			return nil
		}
	}
	if err := handshake(leaf(66, "gone", x509.ExtKeyUsageClientAuth)); err == nil {
		t.Error("the server took a revoked client certificate")
	}
	if err := handshake(leaf(67, "kept", x509.ExtKeyUsageClientAuth)); err != nil {
		t.Errorf("a client certificate the list doesn't name: %v", err)
	}

	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &otherKey.PublicKey, otherKey)
	other, _ := x509.ParseCertificate(otherDER)
	foreign, _ := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour)}, other, otherKey)
	if _, err := serverTLSConfig(&ServerConfig{CA: caPEM, Cert: certPEM, Key: keyPEM, CRL: foreign}); err == nil {
		t.Error("a list another CA signed was accepted")
	}
}
