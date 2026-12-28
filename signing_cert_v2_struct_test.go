package timestamp

import (
	"crypto/x509/pkix"
	_ "embed"
	"encoding/asn1"
	"encoding/hex"
	"testing"
)

//go:embed testdata/openssl-signing-certificate-v2.der
var openSSLsigningCertificateV2 []byte

func TestOpenSSLSigningCertificateV2(t *testing.T) {
	var scv2 signingCertificateV2
	if _, err := asn1.Unmarshal(openSSLsigningCertificateV2, &scv2); err != nil {
		t.Error(err)
		return
	}

	if len(scv2.Certs) != 2 {
		t.Error("Expected one essCertIDv2")
		return
	}

	// Check against the cert hash from openssl asn1parse
	if hex.EncodeToString(scv2.Certs[0].CertHash) != "5ddfa71077647b6a450869fb25e8b95fc10b72eafaabb6665cca2b982ce4a350" {
		t.Error("Unxpected certificate hash")
	}
	if hex.EncodeToString(scv2.Certs[1].CertHash) != "a568649f2cff70ad17a524e4d92daefcef1a1babaad15bf158c2de561f3c6d3d" {
		t.Error("Unxpected certificate hash")
	}
	if hex.EncodeToString(scv2.Certs[1].IssuerSerial.SerialNumber.Bytes()) != "7997d96885a20d8631bce49c6745027ee19ce823" {
		t.Error("Unxpected serial number")
	}

	// Check if we can parse the issuer name value
	var issuerRDN pkix.RDNSequence
	if rest, err := asn1.Unmarshal(scv2.Certs[1].IssuerSerial.IssuerName.Name.Bytes, &issuerRDN); err != nil {
		t.Error(err)
		return
	} else if len(rest) != 0 {
		t.Error("trailing data after issuer")
	}

	var issuer pkix.Name
	issuer.FillFromRDNSequence(&issuerRDN)
	if len(issuer.Organization) == 0 || issuer.Organization[0] != "Digitorus" {
		t.Error("Unexpected issuer organization")
	}
}
