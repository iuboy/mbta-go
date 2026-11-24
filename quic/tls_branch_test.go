package quic

// tls_branch_test.go：mbta/1 分支（QUIC + TLS 1.3）的传输级回归——恢复分支
// 的最小保障（协议行为由传输无关 conformance 覆盖，此处只证传输握手与 ALPN）。

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeSelfSignedTLSCert 生成自签 ECDSA P-256 证书（SAN = localhost / 127.0.0.1）
// 供 mbta/1 分支（标准 TLS 1.3）使用——GM 分支用 SM2（见 close_quic_test.go）。
func writeSelfSignedTLSCert(t *testing.T, dir string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	write := func(name, blockType string, der []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}
	return write("server.crt", "CERTIFICATE", der), write("server.key", "EC PRIVATE KEY", keyDER)
}

// TestTLSBranch_TLS13Handshake mbta/1 分支传输握手回归：Listen/Dial 走
// ALPN mbta/1（TLS 1.3），首条 stream 可开（control 语义由协议层保证）。
func TestTLSBranch_TLS13Handshake(t *testing.T) {
	certFile, keyFile := writeSelfSignedTLSCert(t, t.TempDir())
	ln, err := Listen(TransportServerConfig{
		Address:        "127.0.0.1:0",
		TLSCredentials: &TLSServerCredentials{CertFile: certFile, KeyFile: keyFile},
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type accepted struct {
		streamOpen bool
		err        error
	}
	ac := make(chan accepted, 1)
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			ac <- accepted{err: err}
			return
		}
		s, role, err := conn.AcceptStream(ctx)
		if err != nil {
			ac <- accepted{err: err}
			return
		}
		_ = s.Close()
		ac <- accepted{streamOpen: role == "control"}
	}()

	aconn, err := Dial(ctx, TransportClientConfig{
		Server:         ln.Addr().String(),
		TLSCredentials: &TLSClientCredentials{InsecureSkipVerify: true}, //nolint:gosec // 测试内自签证书
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer aconn.CloseWithError(0, "done") //nolint:errcheck // 测试收尾的尽力关闭

	ctrl, err := aconn.QC.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open control stream: %v", err)
	}
	_ = ctrl.Close()

	select {
	case r := <-ac:
		if r.err != nil {
			t.Fatalf("server side: %v", r.err)
		}
		if !r.streamOpen {
			t.Fatal("first stream role != control")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for server accept")
	}
}

// TestBranchSelect_ExactlyOne 分支二选一校验：双凭证与零凭证都 fail-fast。
func TestBranchSelect_ExactlyOne(t *testing.T) {
	both := TransportServerConfig{
		Address:        "127.0.0.1:0",
		TLSCredentials: &TLSServerCredentials{CertFile: "c", KeyFile: "k"},
		GMCredentials:  &GMServerCredentials{CertFile: "c", KeyFile: "k"},
	}
	if _, _, err := branchSelect(both.TLSCredentials, both.GMCredentials, "probe"); err == nil {
		t.Fatal("both credentials accepted; want mutual-exclusion error")
	}
	neither := TransportServerConfig{Address: "127.0.0.1:0"}
	if _, _, err := branchSelect(neither.TLSCredentials, neither.GMCredentials, "probe"); err == nil {
		t.Fatal("no credentials accepted; want credentials-required error")
	}
	var nilGM *GMServerCredentials
	if alpn, isGM, err := branchSelect(&TLSServerCredentials{}, nilGM, "probe"); err != nil || isGM || alpn != ALPNMbta1 {
		t.Errorf("TLS branch select = (%q,%v,%v), want (mbta/1,false,nil)", alpn, isGM, err)
	}
	var nilTLS *TLSServerCredentials
	if alpn, isGM, err := branchSelect(nilTLS, &GMServerCredentials{}, "probe"); err != nil || !isGM || alpn != ALPNMbta2 {
		t.Errorf("GM branch select = (%q,%v,%v), want (mbta/2,true,nil)", alpn, isGM, err)
	}
}
