package timestamp

import (
	"bytes"
	"crypto"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

func TestCreateResponseMLDSA(t *testing.T) {
	for _, tc := range []struct {
		name   string
		params mldsa.Parameters
		oid    asn1.ObjectIdentifier
	}{
		{"ML-DSA-44", mldsa.MLDSA44(), pkcs7.OIDSignatureAlgorithmMLDSA44},
		{"ML-DSA-65", mldsa.MLDSA65(), pkcs7.OIDSignatureAlgorithmMLDSA65},
		{"ML-DSA-87", mldsa.MLDSA87(), pkcs7.OIDSignatureAlgorithmMLDSA87},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			key, cert, roots := newMLDSATSA(t, tc.params, now)
			req, err := ParseRequest(reqNonce)
			if err != nil {
				t.Fatal(err)
			}
			stamp := Timestamp{
				HashAlgorithm: req.HashAlgorithm, HashedMessage: req.HashedMessage,
				Nonce: req.Nonce, Time: now, Policy: asn1.ObjectIdentifier{1, 2, 3, 4},
				AddTSACertificate: true,
			}
			reply, err := stamp.CreateResponseWithOpts(cert, key, crypto.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParseResponse(reply)
			if err != nil {
				t.Fatal(err)
			}
			if got.HashAlgorithm != req.HashAlgorithm || !bytes.Equal(got.HashedMessage, req.HashedMessage) {
				t.Fatalf("unexpected message imprint: %v %x", got.HashAlgorithm, got.HashedMessage)
			}
			if got.Nonce == nil || got.Nonce.Cmp(req.Nonce) != 0 {
				t.Fatalf("nonce = %v, want %v", got.Nonce, req.Nonce)
			}
			token, err := pkcs7.Parse(got.RawToken)
			if err != nil {
				t.Fatal(err)
			}
			if len(token.Signers) != 1 || !token.Signers[0].DigestEncryptionAlgorithm.Algorithm.Equal(tc.oid) {
				t.Fatalf("expected one signer using %s", tc.oid)
			}
			if err := token.VerifyWithOpts(x509.VerifyOptions{
				Roots: roots, CurrentTime: now,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func newMLDSATSA(t testing.TB, params mldsa.Parameters, now time.Time) (*mldsa.PrivateKey, *x509.Certificate, *x509.CertPool) {
	t.Helper()
	rootKey, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "Timestamp Test Root"},
		SerialNumber:          big.NewInt(1),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(nil, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	certTemplate := &x509.Certificate{
		Subject:      pkix.Name{CommonName: "Timestamp Test TSA"},
		SerialNumber: big.NewInt(2),
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}
	der, err := x509.CreateCertificate(nil, certTemplate, root, key.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	return key, cert, roots
}

func BenchmarkMLDSAResponse(b *testing.B) {
	for _, tc := range []struct {
		name   string
		params mldsa.Parameters
	}{
		{"ML-DSA-44", mldsa.MLDSA44()},
		{"ML-DSA-65", mldsa.MLDSA65()},
		{"ML-DSA-87", mldsa.MLDSA87()},
	} {
		b.Run(tc.name, func(b *testing.B) {
			now := time.Now().UTC().Truncate(time.Second)
			key, cert, _ := newMLDSATSA(b, tc.params, now)
			digest := sha512.Sum512([]byte("Timestamp benchmark document"))
			stamp := Timestamp{
				HashAlgorithm: crypto.SHA512, HashedMessage: digest[:],
				Nonce: big.NewInt(123), Time: now, Policy: asn1.ObjectIdentifier{1, 2, 3, 4},
				AddTSACertificate: true,
			}
			b.ReportAllocs()
			for b.Loop() {
				resp, err := stamp.CreateResponseWithOpts(cert, key, crypto.SHA512)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := ParseResponse(resp); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
