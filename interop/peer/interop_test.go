package interop

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"trev.zip/llc/trevrpc/trevrpc-go/qmux"
)

const alpn = "echo-qmux-02"

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testCertificate(t *testing.T) (string, string, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	check(t, err)
	k, err := x509.MarshalECPrivateKey(key)
	check(t, err)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	encoded := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: k})
	dir := t.TempDir()
	crt, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	check(t, os.WriteFile(crt, cert, 0600))
	check(t, os.WriteFile(keyFile, encoded, 0600))
	identity, err := tls.X509KeyPair(cert, encoded)
	check(t, err)
	trust := x509.NewCertPool()
	trust.AppendCertsFromPEM(cert)
	return crt, keyFile, &tls.Config{Certificates: []tls.Certificate{identity}, RootCAs: trust,
		ServerName: "localhost", MinVersion: tls.VersionTLS13, NextProtos: []string{alpn}}
}

func TestInterop(t *testing.T) {
	for _, role := range []string{"client", "server"} {
		t.Run("MoonBit_"+role, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cert, key, config := testCertificate(t)
			port := "0"
			var listener *net.TCPListener
			if role == "client" {
				ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
				check(t, err)
				listener = ln
				defer ln.Close()
				check(t, ln.SetDeadline(time.Now().Add(12*time.Second)))
				port = strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
			}
			cmd := exec.CommandContext(ctx, "node", "../tls.cjs", role, port, cert, key)
			cmd.Stderr = os.Stderr
			out, err := cmd.StdoutPipe()
			check(t, err)
			check(t, cmd.Start())
			waited := false
			defer func() {
				if !waited {
					cancel()
					_ = cmd.Wait()
				}
			}()
			scanner := bufio.NewScanner(out)
			var conn *tls.Conn
			goRole := qmux.RoleServer
			if role == "client" {
				raw, err := listener.AcceptTCP()
				check(t, err)
				conn = tls.Server(raw, config)
			} else {
				if !scanner.Scan() {
					t.Fatal("MoonBit listener missing port")
				}
				p, err := strconv.Atoi(scanner.Text())
				check(t, err)
				raw, err := (&net.Dialer{}).DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", p))
				check(t, err)
				conn = tls.Client(raw, config)
				goRole = qmux.RoleClient
			}
			defer conn.Close()
			check(t, conn.SetDeadline(time.Now().Add(12*time.Second)))
			check(t, conn.HandshakeContext(ctx))
			if conn.ConnectionState().NegotiatedProtocol != alpn {
				t.Fatal("bad ALPN")
			}
			params := qmux.Parameters{InitialMaxData: 65536, InitialMaxStreamDataBidiRemote: 8192,
				InitialMaxStreamDataBidiLocal: 8192, InitialMaxStreamsBidi: 4, MaxDatagramFrameSize: 256}
			session, err := qmux.Open(ctx, qmux.NewStreamConn(conn, 16382), goRole, qmux.Config{Version: &qmux.Draft02, Parameters: params})
			check(t, err)
			if goRole == qmux.RoleClient {
				stream, err := session.OpenStreamSync(ctx)
				check(t, err)
				_, err = stream.Write([]byte("Go stream"))
				check(t, err)
				check(t, stream.Close())
				check(t, session.SendDatagram([]byte("Go datagram")))
				reply, err := io.ReadAll(stream)
				check(t, err)
				d, err := session.ReceiveDatagram(ctx)
				check(t, err)
				if string(reply) != "Go stream" || string(d) != "Go datagram" {
					t.Fatal("wrong echo")
				}
				check(t, session.CloseWithError(0, "done"))
			} else {
				stream, err := session.AcceptStream(ctx)
				check(t, err)
				msg, err := io.ReadAll(stream)
				check(t, err)
				d, err := session.ReceiveDatagram(ctx)
				check(t, err)
				if string(msg) != "MoonBit stream" || string(d) != "MoonBit datagram" {
					t.Fatal("wrong request")
				}
				_, err = stream.Write(msg)
				check(t, err)
				check(t, stream.Close())
				check(t, session.SendDatagram(d))
				select {
				case <-session.Done():
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			if !scanner.Scan() || scanner.Text() != "PASS" {
				t.Fatal("MoonBit did not complete")
			}
			err = cmd.Wait()
			waited = true
			check(t, err)
		})
	}
}
