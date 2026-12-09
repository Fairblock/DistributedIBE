package distIBE

import (
	"math/big"
	"testing"

	"github.com/drand/kyber"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/group/mod"
)

// BLS12-381 scalar field order.
var blsScalarOrder = bigFromHex("0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")

func scalarValue(t *testing.T, s kyber.Scalar) *big.Int {
	t.Helper()
	m, ok := s.(*mod.Int)
	if !ok {
		t.Fatalf("unexpected scalar type %T", s)
	}
	return new(big.Int).Set(&m.V)
}


func checkFullWidthRandom(t *testing.T, what string, v *big.Int) {
	t.Helper()
	if v.Sign() <= 0 || v.Cmp(blsScalarOrder) >= 0 {
		t.Fatalf("%s out of range [1, q-1]: %s", what, v.Text(16))
	}
	mag := new(big.Int).Sub(blsScalarOrder, v)
	if v.Cmp(mag) < 0 {
		mag.Set(v)
	}
	if mag.BitLen() < 128 {
		t.Fatalf("%s has only %d bits of magnitude mod q: %s", what, mag.BitLen(), v.Text(16))
	}
}


func expectedBitProbability(k int) float64 {
	// Count values in [0, q) with bit k set; 0 does not have it set, so this is
	// also the count over [1, q-1].
	block := new(big.Int).Lsh(big.NewInt(1), uint(k+1))
	half := new(big.Int).Lsh(big.NewInt(1), uint(k))
	full, rem := new(big.Int).QuoRem(blsScalarOrder, block, new(big.Int))
	count := new(big.Int).Mul(full, half)
	if rem.Cmp(half) > 0 {
		count.Add(count, rem.Sub(rem, half))
	}
	p, _ := new(big.Rat).SetFrac(count, new(big.Int).Sub(blsScalarOrder, big.NewInt(1))).Float64()
	return p
}


func checkBitBalance(t *testing.T, what string, values []*big.Int) {
	t.Helper()
	n := float64(len(values))
	for bit := 0; bit < blsScalarOrder.BitLen(); bit++ {
		set := 0
		for _, v := range values {
			set += int(v.Bit(bit))
		}
		f, want := float64(set)/n, expectedBitProbability(bit)
		if f < want-0.08 || f > want+0.08 {
			t.Fatalf("%s: bit %d set in %.3f of samples, expected %.3f", what, bit, f, want)
		}
	}
}

func TestExpectedBitProbability(t *testing.T) {
	// Low bits are balanced; the top bits are not, because q < 2^255.
	if p := expectedBitProbability(0); p < 0.4999 || p > 0.5001 {
		t.Fatalf("bit 0: %f", p)
	}
	for _, k := range []int{252, 253, 254} {
		if p := expectedBitProbability(k); p < 0.447 || p > 0.449 {
			t.Fatalf("bit %d: %f", k, p)
		}
	}
	if p := expectedBitProbability(255); p != 0 {
		t.Fatalf("bit 255: %f", p)
	}
}

func TestScalarFieldOrder(t *testing.T) {
	q, err := scalarFieldOrder()
	if err != nil {
		t.Fatal(err)
	}
	if q.Cmp(blsScalarOrder) != 0 {
		t.Fatalf("scalar field order mismatch: %s", q.Text(16))
	}
}

func TestCreateRandomPolynomialCoefficientsAreFullWidth(t *testing.T) {
	s := bls.NewBLS12381Suite()
	msk := s.G1().Scalar().Pick(s.RandomStream())

	const threshold = 11
	var coeffs []*big.Int
	seen := map[string]bool{}
	for len(coeffs) < 2000 {
		poly, err := createRandomPolynomial(threshold, msk)
		if err != nil {
			t.Fatal(err)
		}
		if len(poly) != threshold {
			t.Fatalf("got %d coefficients, want %d", len(poly), threshold)
		}
		if !poly[0].Equal(msk) {
			t.Fatal("constant term is not the master secret key")
		}
		for i := 1; i < len(poly); i++ {
			v := scalarValue(t, poly[i])
			checkFullWidthRandom(t, "coefficient", v)
			if seen[v.String()] {
				t.Fatal("repeated coefficient")
			}
			seen[v.String()] = true
			coeffs = append(coeffs, v)
		}
	}
	checkBitBalance(t, "coefficients", coeffs)
}

func TestCreateRandomPolynomialDoesNotAliasMSK(t *testing.T) {
	s := bls.NewBLS12381Suite()
	msk := s.G1().Scalar().Pick(s.RandomStream())
	orig := msk.Clone()
	poly, err := createRandomPolynomial(3, msk)
	if err != nil {
		t.Fatal(err)
	}
	poly[0].Add(poly[0], s.G1().Scalar().One())
	if !msk.Equal(orig) {
		t.Fatal("changing the polynomial changed the caller's master secret key")
	}
}

func TestCreateRandomPolynomialRejectsBadInput(t *testing.T) {
	s := bls.NewBLS12381Suite()
	msk := s.G1().Scalar().Pick(s.RandomStream())

	if _, err := createRandomPolynomial(0, msk); err == nil {
		t.Fatal("threshold 0 accepted")
	}
	if _, err := createRandomPolynomial(3, nil); err == nil {
		t.Fatal("nil master secret key accepted")
	}
	poly, err := createRandomPolynomial(1, msk)
	if err != nil || len(poly) != 1 || !poly[0].Equal(msk) {
		t.Fatalf("threshold 1: poly=%v err=%v", poly, err)
	}
}

func TestGenerateMSKAndMPKIsFullWidth(t *testing.T) {
	s := bls.NewBLS12381Suite()
	var keys []*big.Int
	seen := map[string]bool{}
	for i := 0; i < 2000; i++ {
		msk, mpk, err := GenerateMSKAndMPK(blsScalarOrder)
		if err != nil {
			t.Fatal(err)
		}
		v := scalarValue(t, msk)
		checkFullWidthRandom(t, "master secret key", v)
		if seen[v.String()] {
			t.Fatal("repeated master secret key")
		}
		seen[v.String()] = true
		keys = append(keys, v)

		if i < 20 && !mpk.Equal(s.G1().Point().Mul(msk, s.G1().Point().Base())) {
			t.Fatal("master public key does not match master secret key")
		}
	}
	checkBitBalance(t, "master secret keys", keys)
}

func TestGenerateMSKAndMPKRejectsWrongGroupOrder(t *testing.T) {
	bad := []*big.Int{
		nil,
		big.NewInt(0),
		big.NewInt(-1),
		big.NewInt(1 << 62),
		new(big.Int).Add(blsScalarOrder, big.NewInt(1)),
		new(big.Int).Sub(blsScalarOrder, big.NewInt(1)),
	}
	for _, q := range bad {
		msk, mpk, err := GenerateMSKAndMPK(q)
		if err == nil || msk != nil || mpk != nil {
			t.Fatalf("group order %v accepted", q)
		}
	}
}

func TestGenerateSharesStillReconstructs(t *testing.T) {
	const n, threshold = 7, 4
	shares, mpk, commits, err := GenerateShares(n, threshold)
	if err != nil {
		t.Fatal(err)
	}
	for _, sh := range shares {
		if !VerifyVSSShare(sh, commits) {
			t.Fatal("share failed VSS verification")
		}
	}
	for i := 1; i < len(commits); i++ {
		if commits[i].Equal(commits[0]) {
			t.Fatal("commitment equals master public key")
		}
	}
	secret, err := RegenerateSecret(threshold, shares[2:2+threshold])
	if err != nil {
		t.Fatal(err)
	}
	s := bls.NewBLS12381Suite()
	if !s.G1().Point().Mul(secret, nil).Equal(mpk) {
		t.Fatal("reconstructed secret does not match master public key")
	}
}
