package ssh2_test

import (
	"crypto/rand"
	"crypto/rsa"
)

func rsaGen(bits int) (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, bits) }
