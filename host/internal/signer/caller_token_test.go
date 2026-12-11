package signer

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A registration token signCallerToken signed with ecdsa.SignASN1 on the operator authority's
// *ecdsa.PrivateKey, before the key was held as a crypto.Signer, and the throwaway key it was
// signed with. Only this test uses the key.
const (
	tokenBeforeSigner    = "naru-ct-eyJuYW1lIjoid3MtcHJvdmlkZXIiLCJub25jZSI6IjAwMTEyMjMzNDQ1NTY2Nzc4ODk5YWFiYmNjZGRlZWZmMDAxMTIyMzM0NDU1NjY3Nzg4OTlhYWJiY2NkZGVlZmYiLCJleHBpcmVzQXQiOiIyMDMwLTAxLTAxVDAwOjAwOjAwWiJ9.MEYCIQDMwzAy--UcYw6r1w_o6Yp3F_VcIYuLFwmtmZlrSu4T2wIhALVrYWgw1u72XBckBG8N9lwCkpXMfNwU_ZnkQ279gumf"
	tokenBeforeSignerKey = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgqkOU2USLdbj0ORqt
/AQTQeVOtFTYdJsjkKylYpA5oWehRANCAAQ0MotlEk0dRmlsVbCbny4168B2XI3v
8mqEMWcX8W8BIC+vGmn8fyziZp49OaPWCFJffPR8aPZtUM6srMsiF8JE
-----END PRIVATE KEY-----
`
)

func TestARegistrationTokenSignedBeforeTheKeyWasACryptoSignerStillVerifies(t *testing.T) {
	block, _ := pem.Decode([]byte(tokenBeforeSignerKey))
	require.NotNil(t, block)
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	require.NoError(t, err)
	key := k.(crypto.Signer)
	expires := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

	claims, err := verifyCallerToken(key.Public(), tokenBeforeSigner, expires.Add(-time.Hour))
	require.NoError(t, err, "a token issued before the change registers after it")
	assert.Equal(t, callerClaims{Name: "ws-provider", Nonce: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", ExpiresAt: expires}, claims)

	again, err := signCallerToken(key, claims)
	require.NoError(t, err)
	_, err = verifyCallerToken(key.Public(), again, expires.Add(-time.Hour))
	assert.NoError(t, err, "and one signed through crypto.Signer verifies the same way")
}
