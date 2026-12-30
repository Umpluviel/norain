package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mholt/acmez/v3/acme"
)

// A local directory models an account with an already valid authorization.
// The client still has to create an order, sign a CSR and fetch a matching
// certificate. No public CA, DNS changes or privileged listener is needed.
func TestACMELocalDirectory(t *testing.T) {
	for _, tc := range []struct{ kind, host, profile string }{
		{"dns", "norain.example.org", ""},
		{"ip", "192.0.2.12", "shortlived"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			key := func() *ecdsa.PrivateKey {
				k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return k
			}
			accountDER, err := x509.MarshalECPrivateKey(key())
			if err != nil {
				t.Fatal(err)
			}
			ca := key()
			now := time.Now()
			root := &x509.Certificate{
				SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Norain test CA"},
				IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			}
			raw, err := x509.CreateCertificate(rand.Reader, root, root, &ca.PublicKey, ca)
			if err != nil {
				t.Fatal(err)
			}
			root, err = x509.ParseCertificate(raw)
			if err != nil {
				t.Fatal(err)
			}
			id := acme.Identifier{Type: tc.kind, Value: tc.host}
			issued := make(chan []byte, 1)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				base := "https://" + r.Host
				w.Header().Set("Replay-Nonce", rand.Text())
				w.Header().Set("Content-Type", "application/json")
				var body []byte
				if r.Method == http.MethodPost {
					var jws struct{ Payload string }
					if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
						http.Error(w, "missing JWS", http.StatusBadRequest)
						return
					}
					decoded, err := base64.RawURLEncoding.DecodeString(jws.Payload)
					if err != nil {
						http.Error(w, "invalid JWS", http.StatusBadRequest)
						return
					}
					body = decoded
				}
				send := func(status int, v any) {
					w.WriteHeader(status)
					if err := json.NewEncoder(w).Encode(v); err != nil {
						t.Error(err)
					}
				}
				order := acme.Order{Status: "ready", Identifiers: []acme.Identifier{id},
					Authorizations: []string{base + "/authz"}, Finalize: base + "/finalize"}
				switch r.URL.Path {
				case "/directory":
					send(200, acme.Directory{
						NewNonce: base + "/nonce", NewAccount: base + "/account", NewOrder: base + "/order",
						Meta: &acme.DirectoryMeta{Profiles: map[string]string{"shortlived": "6 days"}},
					})
				case "/nonce":
					w.WriteHeader(http.StatusNoContent)
				case "/account":
					w.Header().Set("Location", base+"/accounts/1")
					send(201, acme.Account{Status: "valid"})
				case "/order":
					var req acme.Order
					if json.Unmarshal(body, &req) != nil || len(req.Identifiers) != 1 || req.Identifiers[0] != id || req.Profile != tc.profile {
						t.Errorf("wrong order identifiers or profile: %v %q", req.Identifiers, req.Profile)
						http.Error(w, "bad order", 400)
						return
					}
					w.Header().Set("Location", base+"/orders/1")
					send(201, order)
				case "/authz":
					send(200, acme.Authorization{Status: "valid", Identifier: id})
				case "/finalize":
					var req struct{ CSR string }
					if json.Unmarshal(body, &req) != nil {
						http.Error(w, "missing CSR", 400)
						return
					}
					der, _ := base64.RawURLEncoding.DecodeString(req.CSR)
					csr, err := x509.ParseCertificateRequest(der)
					if err != nil || csr.CheckSignature() != nil || len(csr.DNSNames)+len(csr.IPAddresses) != 1 {
						http.Error(w, "invalid CSR", 400)
						return
					}
					leaf := &x509.Certificate{
						SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
						DNSNames: csr.DNSNames, IPAddresses: csr.IPAddresses,
						ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
					}
					if err := leaf.VerifyHostname(tc.host); err != nil {
						t.Error(err)
						http.Error(w, "wrong SAN", 400)
						return
					}
					cert, err := x509.CreateCertificate(rand.Reader, leaf, root, csr.PublicKey, ca)
					if err != nil {
						t.Error(err)
						http.Error(w, "signing failed", 400)
						return
					}
					select {
					case issued <- cert:
					default:
						http.Error(w, "already issued", 400)
						return
					}
					order.Status, order.Certificate = "valid", base+"/certificate"
					send(200, order)
				case "/certificate":
					select {
					case der := <-issued:
						w.Header().Set("Content-Type", "application/pem-certificate-chain")
						if err := pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
							t.Error(err)
						}
					default:
						http.Error(w, "not issued", 400)
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(root)
			roots.AddCert(server.Certificate())
			opt := TLSOptions{
				Host: tc.host, Bind: "127.0.0.1", Directory: server.URL + "/directory",
				Challenge: "http-01", AgreeTOS: true,
			}
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			chain, keyPEM, err := requestACME(ctx, opt, accountDER, roots)
			if err != nil {
				t.Fatal(err)
			}
			pair, err := tls.X509KeyPair(chain, keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(pair.Certificate[0])
			if err != nil {
				t.Fatal(err)
			}
			if _, err = leaf.Verify(x509.VerifyOptions{DNSName: tc.host, Roots: roots}); err != nil {
				t.Fatal(err)
			}
			// A trusted directory does not imply that its issued leaf is
			// trusted. Simulate a staging CA missing from the client's store.
			onlyDirectory := x509.NewCertPool()
			onlyDirectory.AddCert(server.Certificate())
			if tc.kind == "dns" {
				testLiveTLSRenewal(t, opt, roots, onlyDirectory, accountDER, chain, keyPEM)
			}
			if chain, private, err := requestACME(ctx, opt, accountDER, onlyDirectory); err == nil || len(chain)+len(private) != 0 {
				t.Fatal("untrusted issued chain was accepted")
			}
		})
	}
}
