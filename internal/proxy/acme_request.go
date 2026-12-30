package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"
)

func generateACMEKey() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return x509.MarshalECPrivateKey(key)
}

// ACME endpoints and certificates from the CA must both use a trusted chain.
// The optional test root is only supplied by an in-process loopback test.
func requestACME(ctx context.Context, opt TLSOptions, accountDER []byte, roots *x509.CertPool) ([]byte, []byte, error) {
	key, err := x509.ParseECPrivateKey(accountDER)
	if err != nil {
		return nil, nil, errors.New("ACME 账户密钥无效")
	}
	account := acme.Account{PrivateKey: key, TermsOfServiceAgreed: opt.AgreeTOS}
	if opt.Email != "" {
		account.Contact = []string{"mailto:" + opt.Email}
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}}
	defer tr.CloseIdleConnections()
	client := &acmez.Client{
		Client: &acme.Client{Directory: opt.Directory, UserAgent: "Norain", HTTPClient: &http.Client{
			Transport: acmeHTTPS{tr}, Timeout: 45 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		}},
		ChallengeSolvers: map[string]acmez.Solver{opt.Challenge: newChallengeSolver(opt, &challengePool{})},
	}
	directory, err := client.GetDirectory(ctx)
	if err != nil {
		return nil, nil, err
	}
	account, err = client.NewAccount(ctx, account)
	if err != nil {
		return nil, nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := acmez.NewCSR(leafKey, []string{opt.Host})
	if err != nil {
		return nil, nil, err
	}
	order, err := acmez.OrderParametersFromCSR(account, csr)
	if err != nil {
		return nil, nil, err
	}
	if _, e := netip.ParseAddr(opt.Host); e == nil && directory.Meta != nil {
		if _, ok := directory.Meta.Profiles["shortlived"]; ok {
			order.Profile = "shortlived"
		}
	}
	certificates, err := client.ObtainCertificate(ctx, order)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, nil, err
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	for _, cert := range certificates {
		pair, e := tls.X509KeyPair(cert.ChainPEM, pemKey)
		if e == nil && verifyServerCertificate(&pair, opt.Host, roots) == nil {
			return cert.ChainPEM, pemKey, nil
		}
	}
	return nil, nil, errors.New("没有与申请主机及密钥匹配、受本机信任的有效证书链")
}

type acmeHTTPS struct{ inner http.RoundTripper }

func (t acmeHTTPS) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != "https" || r.URL.User != nil {
		return nil, errors.New("ACME 服务地址必须使用 HTTPS")
	}
	return t.inner.RoundTrip(r)
}

func verifyServerCertificate(cert *tls.Certificate, host string, roots *x509.CertPool) error {
	if len(cert.Certificate) == 0 || host == "" {
		return errors.New("缺少证书或主机名")
	}
	chain := x509.NewCertPool()
	for _, b := range cert.Certificate[1:] {
		ca, e := x509.ParseCertificate(b)
		if e != nil {
			return e
		}
		chain.AddCert(ca)
	}
	leaf, e := x509.ParseCertificate(cert.Certificate[0])
	if e != nil {
		return e
	}
	if _, e = leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: chain, Roots: roots}); e != nil {
		return e
	}
	cert.Leaf = leaf
	return nil
}
