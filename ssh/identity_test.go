package ssh

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"testing"

	cryptossh "golang.org/x/crypto/ssh"
)

// A session's identity is what the SSH authentication proved: the user a
// password was checked for, or the key itself (its fingerprint), with the
// authorized_keys comment as a label. A name sent with a key is only claimed.
func TestIdentityIsWhatAuthenticationProved(t *testing.T) {
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostPEM, err := cryptossh.MarshalPrivateKey(hostPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	_, userPriv, _ := ed25519.GenerateKey(rand.Reader)
	userSigner, _ := cryptossh.NewSignerFromKey(userPriv)
	line := string(cryptossh.MarshalAuthorizedKey(userSigner.PublicKey()))
	line = line[:len(line)-1] + " kate's laptop\n"
	sc, err := serverSSHConfig(&ServerConfig{HostKey: pem.EncodeToMemory(hostPEM),
		Users: map[string]string{"carol": "hunter2"}, AuthorizedKeys: []string{line}})
	if err != nil {
		t.Fatal(err)
	}
	connect := func(cc *cryptossh.ClientConfig) (user, auth, name string) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		b, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		a, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, _, _, err := cryptossh.NewServerConn(a, sc)
			if err != nil {
				return
			}
			user, auth, name = identityOf(conn)
			conn.Close()
		}()
		cc.HostKeyCallback = cryptossh.InsecureIgnoreHostKey() //nolint:gosec // the server's identity isn't what's tested
		if c, _, _, err := cryptossh.NewClientConn(b, "x", cc); err == nil {
			c.Close()
		}
		<-done
		return
	}
	if u, a, n := connect(&cryptossh.ClientConfig{User: "carol", Auth: []cryptossh.AuthMethod{cryptossh.Password("hunter2")}}); u != "carol" || a != "password" || n != "" {
		t.Errorf("password: %q %q %q", u, a, n)
	}
	u, a, n := connect(&cryptossh.ClientConfig{User: "root", Auth: []cryptossh.AuthMethod{cryptossh.PublicKeys(userSigner)}})
	if u != cryptossh.FingerprintSHA256(userSigner.PublicKey()) || a != "public-key" || n != "kate's laptop" {
		t.Errorf("key: %q %q %q", u, a, n)
	}
}
