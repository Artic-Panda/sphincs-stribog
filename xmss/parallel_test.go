package xmss

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/kasperdi/SPHINCSPLUS-golang/address"
	"github.com/kasperdi/SPHINCSPLUS-golang/parameters"
)

func TestXMSSParallelAuth(t *testing.T) {

	sequential :=
		parameters.MakeSphincsPlusStreebog512fSimple(false)

	parallel :=
		parameters.MakeSphincsPlusStreebog512fParallelXMSS(
			false, 8,
		)

	skSeed := bytes.Repeat(
		[]byte{0x11}, sequential.N,
	)

	pkSeed := bytes.Repeat(
		[]byte{0x22}, sequential.N,
	)

	message := bytes.Repeat(
		[]byte{0x33}, sequential.N,
	)

	for idx := 0; idx < (1 << sequential.Hprime); idx++ {

		t.Run(fmt.Sprintf("Leaf_%d", idx), func(t *testing.T) {

			adrs := new(address.ADRS)
			adrs.SetLayerAddress(3)
			adrs.SetTreeAddress(12345)

			reference := Xmss_sign(
				sequential,
				message,
				skSeed,
				idx,
				pkSeed,
				adrs.Copy(),
			)

			result := Xmss_sign(
				parallel,
				message,
				skSeed,
				idx,
				pkSeed,
				adrs.Copy(),
			)

			if !bytes.Equal(reference.AUTH, result.AUTH) {
				t.Fatal("Authentication path mismatch")
			}

			if !bytes.Equal(
				reference.WotsSignature,
				result.WotsSignature,
			) {
				t.Fatal("WOTS+ signature mismatch")
			}
		})
	}
}
