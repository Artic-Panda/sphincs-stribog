package cryptoengine

import (
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/tweakable"
)

func TestEngineV6Profile(t *testing.T) {
	e, err := New(8)
	if err != nil {
		t.Fatal(err)
	}
	p := e.params
	tweak, ok := p.Tweak.(*tweakable.Streebog512Tweak)
	if !ok || p.N != 64 || p.W != 16 || p.H != 68 || p.D != 17 || p.Hprime != 4 || p.K != 40 || p.A != 9 || p.T != 512 || p.Len != 131 || p.Workers != 8 || p.FORSWorkers != 8 || p.XMSSWorkers != 0 || !p.RANDOMIZE || tweak.N != 64 || tweak.MessageDigestLength != 54 {
		t.Fatal("unexpected V6 configuration")
	}
	if SignatureSize != 172544 || SignatureSize != p.N*(1+p.K*(p.A+1)+p.H+p.D*p.Len) || PublicKeySize != 128 || PrivateKeySize != 256 {
		t.Fatal("unexpected V6 sizes")
	}
}
