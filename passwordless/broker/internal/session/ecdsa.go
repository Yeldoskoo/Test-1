package session

import (
	"crypto"
	"crypto/ecdsa"
	"errors"
)

// verifyECDSA проверяет ASN.1 DER-подпись ECDSA (формат Secure Enclave и
// Android Keystore при алгоритме SHA256withECDSA).
func verifyECDSA(pub crypto.PublicKey, digest, signature []byte) error {
	k, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("session: неподдерживаемый тип ключа устройства")
	}
	if !ecdsa.VerifyASN1(k, digest, signature) {
		return errors.New("session: подпись ECDSA недействительна")
	}
	return nil
}
