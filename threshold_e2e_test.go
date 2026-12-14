package distIBE

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"math/big"
	"testing"

	enc "github.com/FairBlock/DistributedIBE/encryption"
	"github.com/drand/kyber"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/pairing"
)

// randomSubset returns k distinct keeper indices from 1..n in random order.
func randomSubset(t *testing.T, n, k int) []int {
	t.Helper()
	idx := make([]int, n)
	for i := range idx {
		idx[i] = i + 1
	}
	for i := n - 1; i > 0; i-- { // Fisher-Yates with crypto/rand
		jBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			t.Fatal(err)
		}
		j := int(jBig.Int64())
		idx[i], idx[j] = idx[j], idx[i]
	}
	return idx[:k]
}

// aggregateFor extracts the given keepers' shares and aggregates them.
func aggregateFor(s pairing.Suite, shares []Share, keepers []int, id []byte) (kyber.Point, []uint32) {
	var commits []Commitment
	var extracted []ExtractedKey
	for _, k := range keepers {
		v := shares[k-1].Value
		commits = append(commits, Commitment{s.G1().Point().Mul(v, s.G1().Point().Base()), uint32(k)})
		extracted = append(extracted, Extract(s, v, uint32(k), id))
	}
	return AggregateSK(s, extracted, commits, id)
}

// isIdentityKeyFor checks e(MPK, H(id)) == e(G1, sk), i.e. sk == msk * H(id).
func isIdentityKeyFor(s pairing.Suite, mpk, sk kyber.Point, id []byte) bool {
	qid := s.G2().Point().(kyber.HashablePoint).Hash(id)
	return s.Pair(mpk, qid).Equal(s.Pair(s.G1().Point().Base(), sk))
}

func roundTrip(t *testing.T, mpk, sk kyber.Point, id []byte, msg string) (string, error) {
	t.Helper()
	var ct, pt bytes.Buffer
	if err := enc.Encrypt(mpk, id, &ct, bytes.NewBufferString(msg)); err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	err := enc.Decrypt(mpk, sk, &pt, &ct)
	return pt.String(), err
}

func TestThresholdEndToEnd(t *testing.T) {
	s := bls.NewBLS12381Suite()
	msg := "threshold IBE end-to-end message, longer than thirty-two bytes"

	cases := []struct{ n, threshold int }{
		{2, 2}, {3, 2}, {4, 3}, {7, 4}, {10, 10}, {16, 11},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("n=%d_t=%d", tc.n, tc.threshold), func(t *testing.T) {
			shares, mpk, vssCommits, err := GenerateShares(uint32(tc.n), uint32(tc.threshold))
			if err != nil {
				t.Fatal(err)
			}
			if len(vssCommits) != tc.threshold {
				t.Fatalf("got %d VSS commitments, want %d", len(vssCommits), tc.threshold)
			}
			if !vssCommits[0].Equal(mpk) {
				t.Fatal("first VSS commitment is not the master public key")
			}
			for _, sh := range shares {
				if !VerifyVSSShare(sh, vssCommits) {
					t.Fatal("share failed VSS verification")
				}
			}

			id := []byte(fmt.Sprintf("round-%d-%d", tc.n, tc.threshold))

			// Any t keepers give the same key.
			var firstSK kyber.Point
			for trial := 0; trial < 5; trial++ {
				keepers := randomSubset(t, tc.n, tc.threshold)
				sk, invalid := aggregateFor(s, shares, keepers, id)
				if len(invalid) != 0 {
					t.Fatalf("keepers %v: honest shares flagged invalid: %v", keepers, invalid)
				}
				if !isIdentityKeyFor(s, mpk, sk, id) {
					t.Fatalf("keepers %v: aggregated key is not msk*H(id)", keepers)
				}
				if firstSK == nil {
					firstSK = sk.Clone()
				} else if !sk.Equal(firstSK) {
					t.Fatalf("keepers %v: aggregated key differs between subsets", keepers)
				}
				got, err := roundTrip(t, mpk, sk, id, msg)
				if err != nil || got != msg {
					t.Fatalf("keepers %v: decrypt failed: err=%v got=%q", keepers, err, got)
				}
			}

			// All n keepers.
			all := randomSubset(t, tc.n, tc.n)
			sk, invalid := aggregateFor(s, shares, all, id)
			if len(invalid) != 0 || !isIdentityKeyFor(s, mpk, sk, id) {
				t.Fatalf("all keepers: invalid=%v, key correct=%v", invalid, isIdentityKeyFor(s, mpk, sk, id))
			}
			if got, err := roundTrip(t, mpk, sk, id, msg); err != nil || got != msg {
				t.Fatalf("all keepers: decrypt failed: err=%v", err)
			}

			// A key for another ID must not decrypt.
			if _, err := roundTrip(t, mpk, sk, []byte("other-id"), msg); err == nil {
				t.Fatal("key for one ID decrypted a ciphertext for another ID")
			}

			// t-1 keepers must not be able to decrypt.
			for trial := 0; trial < 5; trial++ {
				keepers := randomSubset(t, tc.n, tc.threshold-1)
				sk, _ := aggregateFor(s, shares, keepers, id)
				if isIdentityKeyFor(s, mpk, sk, id) {
					t.Fatalf("keepers %v (t-1): produced the correct identity key", keepers)
				}
				if _, err := roundTrip(t, mpk, sk, id, msg); err == nil {
					t.Fatalf("keepers %v (t-1): decryption succeeded below threshold", keepers)
				}
			}
		})
	}
}

func randInt(t *testing.T, n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		t.Fatal(err)
	}
	return int(v.Int64())
}

// keeperCommitment derives keeper i's public share from the VSS commitments.
func keeperCommitment(s pairing.Suite, commits Commitments, i uint32) Commitment {
	x := bls.NewKyberScalar().SetInt64(int64(i))
	xk := bls.NewKyberScalar().One()
	sp := s.G1().Point().Null()
	for _, c := range commits {
		sp.Add(sp, s.G1().Point().Mul(xk, c))
		xk = bls.NewKyberScalar().Mul(xk, x)
	}
	return Commitment{SP: sp, Index: i}
}

func TestEncryptionRejectsNilKeys(t *testing.T) {
	_, mpk, err := GenerateMSKAndMPK(blsScalarOrder)
	if err != nil {
		t.Fatal(err)
	}
	id := []byte("id")
	var ct bytes.Buffer
	if err := enc.Encrypt(nil, id, &ct, bytes.NewBufferString("msg")); err == nil {
		t.Fatal("encrypt with nil public key accepted")
	}
	ct.Reset()
	if err := enc.Encrypt(mpk, id, &ct, bytes.NewBufferString("msg")); err != nil {
		t.Fatal(err)
	}
	var pt bytes.Buffer
	if err := enc.Decrypt(mpk, nil, &pt, &ct); err == nil {
		t.Fatal("decrypt with nil key accepted")
	}
}

func TestEndToEndWithMaliciousKeepers(t *testing.T) {
	const n, threshold = 9, 5
	s := bls.NewBLS12381Suite()
	shares, mpk, vss, err := GenerateShares(n, threshold)
	if err != nil {
		t.Fatal(err)
	}
	if len(vss) != threshold || !vss[0].Equal(mpk) {
		t.Fatal("bad VSS commitments")
	}
	for _, sh := range shares {
		if !VerifyVSSShare(sh, vss) {
			t.Fatal("share failed VSS check")
		}
	}

	for _, id := range [][]byte{[]byte("100"), []byte("101"), []byte("102")} {
		msg := "message for round " + string(id)
		var ct bytes.Buffer
		if err := enc.Encrypt(mpk, id, &ct, bytes.NewBufferString(msg)); err != nil {
			t.Fatal(err)
		}

		// Keepers 1-5 are honest, 6 claims index 1, 7 sends junk,
		// 8 resends keeper 2's share and 9 is offline.
		var keys []ExtractedKey
		var commits []Commitment
		for i := uint32(1); i <= 8; i++ {
			k := Extract(s, shares[i-1].Value, i, id)
			switch i {
			case 6:
				k.Index = 1
			case 7:
				k.SK = s.G2().Point().Pick(s.RandomStream())
			case 8:
				k = Extract(s, shares[1].Value, 2, id)
			}
			keys = append(keys, k)
			commits = append(commits, keeperCommitment(s, vss, i))
		}

		sk, invalid, err := AggregateSKWithThreshold(s, keys, commits, id, threshold)
		if err != nil {
			t.Fatalf("round %s: %v", id, err)
		}
		requireInvalid(t, invalid, 6, 7, 8)
		var pt bytes.Buffer
		if err := enc.Decrypt(mpk, sk, &pt, bytes.NewReader(ct.Bytes())); err != nil || pt.String() != msg {
			t.Fatalf("round %s: decrypt failed: %v", id, err)
		}

		oldSK, oldInvalid := AggregateSK(s, keys, commits, id)
		requireInvalid(t, oldInvalid, 6, 7, 8)
		if oldSK == nil || !oldSK.Equal(sk) {
			t.Fatalf("round %s: AggregateSK disagrees", id)
		}

		if sk, _, err := AggregateSKWithThreshold(s, keys[1:], commits[1:], id, threshold); err == nil || sk != nil {
			t.Fatalf("round %s: aggregated with only 4 honest keepers", id)
		}

		var ct2, pt2 bytes.Buffer
		if err := enc.Encrypt(mpk, []byte("999"), &ct2, bytes.NewBufferString(msg)); err != nil {
			t.Fatal(err)
		}
		if err := enc.Decrypt(mpk, sk, &pt2, &ct2); err == nil {
			t.Fatalf("round %s: key opened another round", id)
		}
	}

	msk, err := RegenerateSecret(threshold, shares[2:2+threshold])
	if err != nil || !s.G1().Point().Mul(msk, nil).Equal(mpk) {
		t.Fatalf("RegenerateSecret: %v", err)
	}
}
