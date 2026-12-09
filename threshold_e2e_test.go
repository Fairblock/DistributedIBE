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

// aggregateFor extracts fresh identity-key shares for the given keepers and
// aggregates them. Shares are made fresh on every call because AggregateSK
// modifies its inputs in place.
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

			// Exactly t keepers, several random subsets: every subset must give
			// the same correct identity key, and decryption must succeed.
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
