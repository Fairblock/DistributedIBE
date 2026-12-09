package distIBE

import (
	"reflect"

	"github.com/drand/kyber"
	"github.com/drand/kyber/pairing"
)

type Commitment struct {
	SP    kyber.Point
	Index uint32
}

// VerifyShare checks share against c. Both must have the same non-zero index.
func VerifyShare(s pairing.Suite, c Commitment, share ExtractedKey, qid kyber.Point) bool {
	if c.Index == 0 || share.Index != c.Index {
		return false
	}
	if c.SP == nil || share.SK == nil || qid == nil {
		return false
	}
	//e(s1 * P, H(ID))
	a := s.Pair(c.SP.Clone(), qid.Clone())
	//e(P, s1 * H(ID))
	b := s.Pair(s.G1().Point().Base(), share.SK.Clone())
	return reflect.DeepEqual(a, b)

}
