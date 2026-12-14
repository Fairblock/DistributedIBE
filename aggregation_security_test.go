package distIBE

import (
	"bytes"
	"sync"
	"testing"

	"github.com/drand/kyber"
	bls "github.com/drand/kyber-bls12381"
	"github.com/drand/kyber/pairing"
)

// aggInputs returns the shares and commitments for the given keepers.
func aggInputs(s pairing.Suite, shares []Share, keepers []int, id []byte) ([]ExtractedKey, []Commitment) {
	var extracted []ExtractedKey
	var commits []Commitment
	for _, k := range keepers {
		v := shares[k-1].Value
		commits = append(commits, Commitment{s.G1().Point().Mul(v, s.G1().Point().Base()), uint32(k)})
		extracted = append(extracted, Extract(s, v, uint32(k), id))
	}
	return extracted, commits
}

func newAggSetup(t *testing.T, n, threshold int) (pairing.Suite, []Share, kyber.Point, []byte) {
	t.Helper()
	shares, mpk, _, err := GenerateShares(uint32(n), uint32(threshold))
	if err != nil {
		t.Fatal(err)
	}
	return bls.NewBLS12381Suite(), shares, mpk, []byte("aggregation-test-id")
}

func requireDecrypts(t *testing.T, s pairing.Suite, mpk, sk kyber.Point, id []byte) {
	t.Helper()
	if !isIdentityKeyFor(s, mpk, sk, id) {
		t.Fatal("aggregated key is not msk*H(id)")
	}
	const msg = "aggregation security test message"
	if got, err := roundTrip(t, mpk, sk, id, msg); err != nil || got != msg {
		t.Fatalf("decryption failed: err=%v", err)
	}
}

func requireInvalid(t *testing.T, got []uint32, want ...uint32) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("invalid = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("invalid = %v, want %v", got, want)
		}
	}
}

// A keeper claiming another index is flagged and excluded.
func TestAggregateSKRejectsSpoofedIndex(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 6, 3)
	for _, spoofAs := range []uint32{1, 2, 0, 6, 999} {
		extracted, commits := aggInputs(s, shares, []int{1, 2, 4, 5}, id)
		extracted[2].Index = spoofAs // keeper 4

		sk, invalid := AggregateSK(s, extracted, commits, id)
		requireInvalid(t, invalid, 4)
		requireDecrypts(t, s, mpk, sk, id)
	}
}

// Index 0 is never a valid keeper index.
func TestAggregateSKRejectsIndexZero(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 6, 3)
	extracted, commits := aggInputs(s, shares, []int{1, 2, 3, 4}, id)
	extracted[3].Index, commits[3].Index = 0, 0

	sk, invalid := AggregateSK(s, extracted, commits, id)
	requireInvalid(t, invalid, 0)
	requireDecrypts(t, s, mpk, sk, id)
}

// A replayed share is used once and its keeper is not flagged.
func TestAggregateSKIgnoresReplayedShare(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 6, 3)
	extracted, commits := aggInputs(s, shares, []int{2, 3, 5}, id)
	replayE, replayC := aggInputs(s, shares, []int{3}, id)
	extracted = append(extracted, replayE...)
	commits = append(commits, replayC...)

	sk, invalid := AggregateSK(s, extracted, commits, id)
	requireInvalid(t, invalid)
	requireDecrypts(t, s, mpk, sk, id)
}

// Replays don't let fewer than t keepers decrypt.
func TestAggregateSKReplayDoesNotReachThreshold(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 6, 3)
	extracted, commits := aggInputs(s, shares, []int{2, 5, 5, 5}, id)

	sk, _ := AggregateSK(s, extracted, commits, id)
	if isIdentityKeyFor(s, mpk, sk, id) {
		t.Fatal("2 distinct keepers produced the identity key")
	}
}

// Junk under index j is only reported if j has no valid share.
func TestAggregateSKInvalidReportingPerIndex(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 6, 3)
	bad := func() ([]ExtractedKey, []Commitment) {
		e, c := aggInputs(s, shares, []int{4}, id)
		e[0].SK = s.G2().Point().Pick(s.RandomStream())
		return e, c
	}

	for _, badFirst := range []bool{true, false} {
		good, goodC := aggInputs(s, shares, []int{1, 4, 6}, id)
		badE, badC := bad()
		var e []ExtractedKey
		var c []Commitment
		if badFirst {
			e, c = append(badE, good...), append(badC, goodC...)
		} else {
			e, c = append(good, badE...), append(goodC, badC...)
		}
		sk, invalid := AggregateSK(s, e, c, id)
		requireInvalid(t, invalid)
		requireDecrypts(t, s, mpk, sk, id)
	}

	good, goodC := aggInputs(s, shares, []int{1, 2, 6}, id)
	b1, c1 := bad()
	b2, c2 := bad()
	e := append(append(b1, good...), b2...)
	c := append(append(c1, goodC...), c2...)
	sk, invalid := AggregateSK(s, e, c, id)
	requireInvalid(t, invalid, 4)
	requireDecrypts(t, s, mpk, sk, id)
}

// An index mismatch is reported even if that index has a valid share.
func TestAggregateSKReportsIndexMismatchEvenIfOwnerAccepted(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 6, 3)
	extracted, commits := aggInputs(s, shares, []int{1, 2, 3, 5}, id)
	commits[0] = commits[1]

	sk, invalid := AggregateSK(s, extracted, commits, id)
	requireInvalid(t, invalid, 2)
	requireDecrypts(t, s, mpk, sk, id)
}

func TestAggregateSKOrderIndependent(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 9, 5)
	var first kyber.Point
	for trial := 0; trial < 5; trial++ {
		keepers := randomSubset(t, 9, 7)
		extracted, commits := aggInputs(s, shares, keepers, id)
		sk, invalid := AggregateSK(s, extracted, commits, id)
		requireInvalid(t, invalid)
		requireDecrypts(t, s, mpk, sk, id)
		if first == nil {
			first = sk.Clone()
		} else if !sk.Equal(first) {
			t.Fatal("aggregated key depends on which shares or their order")
		}
	}
}

func TestVerifyShareChecksIndex(t *testing.T) {
	s, shares, _, id := newAggSetup(t, 4, 2)
	qid := s.G2().Point().(kyber.HashablePoint).Hash(id)
	e, c := aggInputs(s, shares, []int{3}, id)

	if !VerifyShare(s, c[0], e[0], qid) {
		t.Fatal("valid share rejected")
	}
	mismatch := e[0]
	mismatch.Index = 2
	if VerifyShare(s, c[0], mismatch, qid) {
		t.Fatal("share with a different index accepted")
	}
	zeroE, zeroC := e[0], c[0]
	zeroE.Index, zeroC.Index = 0, 0
	if VerifyShare(s, zeroC, zeroE, qid) {
		t.Fatal("index 0 accepted")
	}
	nilSK := e[0]
	nilSK.SK = nil
	if VerifyShare(s, c[0], nilSK, qid) {
		t.Fatal("nil key accepted")
	}
	nilSP := c[0]
	nilSP.SP = nil
	if VerifyShare(s, nilSP, e[0], qid) {
		t.Fatal("nil commitment accepted")
	}
}

func TestAggregateSKWithThreshold(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 7, 4)

	for _, keepers := range [][]int{{1, 3, 5, 7}, {2, 3, 4, 5, 6}, {1, 2, 3, 4, 5, 6, 7}} {
		extracted, commits := aggInputs(s, shares, keepers, id)
		before := make([]kyber.Point, len(extracted))
		for i := range extracted {
			before[i] = extracted[i].SK.Clone()
		}

		sk, invalid, err := AggregateSKWithThreshold(s, extracted, commits, id, 4)
		if err != nil {
			t.Fatalf("keepers %v: %v", keepers, err)
		}
		requireInvalid(t, invalid)
		requireDecrypts(t, s, mpk, sk, id)

		for i := range extracted {
			if !extracted[i].SK.Equal(before[i]) {
				t.Fatal("input share was modified")
			}
		}
		sk2, _, err := AggregateSKWithThreshold(s, extracted, commits, id, 4)
		if err != nil || !sk2.Equal(sk) {
			t.Fatalf("second call on the same input: err=%v", err)
		}
	}
}

func TestAggregateSKWithThresholdBelowThreshold(t *testing.T) {
	s, shares, _, id := newAggSetup(t, 7, 4)

	// One of four shares spoofs its index.
	extracted, commits := aggInputs(s, shares, []int{1, 2, 3, 4}, id)
	extracted[1].Index = 3
	sk, invalid, err := AggregateSKWithThreshold(s, extracted, commits, id, 4)
	if err == nil || sk != nil {
		t.Fatal("3 valid shares accepted with threshold 4")
	}
	requireInvalid(t, invalid, 2)

	// Three keepers plus a replay.
	extracted, commits = aggInputs(s, shares, []int{1, 2, 3, 3}, id)
	if sk, _, err := AggregateSKWithThreshold(s, extracted, commits, id, 4); err == nil || sk != nil {
		t.Fatal("replay counted towards the threshold")
	}
}

func TestAggregateSKWithThresholdRejectsBadInput(t *testing.T) {
	s, shares, _, id := newAggSetup(t, 5, 3)
	extracted, commits := aggInputs(s, shares, []int{1, 2, 3}, id)

	cases := map[string]func() (kyber.Point, []uint32, error){
		"empty":       func() (kyber.Point, []uint32, error) { return AggregateSKWithThreshold(s, nil, nil, id, 3) },
		"threshold 0": func() (kyber.Point, []uint32, error) { return AggregateSKWithThreshold(s, extracted, commits, id, 0) },
		"few commits": func() (kyber.Point, []uint32, error) {
			return AggregateSKWithThreshold(s, extracted, commits[:2], id, 3)
		},
		"extra commits": func() (kyber.Point, []uint32, error) {
			return AggregateSKWithThreshold(s, extracted[:2], commits, id, 2)
		},
		"all invalid": func() (kyber.Point, []uint32, error) {
			return AggregateSKWithThreshold(s, extracted[:1], commits[1:2], id, 1)
		},
	}
	for name, call := range cases {
		sk, _, err := call()
		if err == nil || sk != nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestAggregateSKWithThresholdHugeThreshold(t *testing.T) {
	s, shares, _, id := newAggSetup(t, 5, 3)
	extracted, commits := aggInputs(s, shares, []int{1, 2, 3}, id)
	for _, th := range []uint32{1 << 31, 1<<32 - 1} {
		if sk, _, err := AggregateSKWithThreshold(s, extracted, commits, id, th); err == nil || sk != nil {
			t.Fatalf("threshold %d accepted with 3 shares", th)
		}
	}
}

func TestAggregateSKNoPanicOnBadInput(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 5, 3)
	extracted, commits := aggInputs(s, shares, []int{1, 2, 3}, id)

	if sk, invalid := AggregateSK(s, nil, nil, id); sk != nil || len(invalid) != 0 {
		t.Fatalf("empty: sk=%v invalid=%v", sk, invalid)
	}
	if sk, _ := AggregateSK(s, extracted, commits[:2], id); sk != nil {
		t.Fatal("fewer commitments than shares returned a key")
	}
	sk, invalid := AggregateSK(s, extracted[:1], commits[1:2], id)
	if sk != nil {
		t.Fatal("no valid share returned a key")
	}
	requireInvalid(t, invalid, 2)

	// Extra commitments are ignored.
	e, c := aggInputs(s, shares, []int{1, 2, 3}, id)
	sk, invalid = AggregateSK(s, e, append(c, commits[0]), id)
	requireInvalid(t, invalid)
	requireDecrypts(t, s, mpk, sk, id)
}

func TestAggregateSKWithThresholdConcurrent(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 5, 3)
	extracted, commits := aggInputs(s, shares, []int{1, 2, 3}, id)
	keys := make([]kyber.Point, 4)
	errs := make([]error, 4)
	var wg sync.WaitGroup
	for g := range keys {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			keys[g], _, errs[g] = AggregateSKWithThreshold(s, extracted, commits, id, 3)
		}(g)
	}
	wg.Wait()
	for g := range keys {
		if errs[g] != nil || !isIdentityKeyFor(s, mpk, keys[g], id) {
			t.Fatalf("goroutine %d: err=%v", g, errs[g])
		}
	}
}

func TestAggregateSKDoesNotModifyInputs(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 5, 3)
	extracted, commits := aggInputs(s, shares, []int{1, 2, 3}, id)
	before := make([][]byte, len(extracted))
	for i := range extracted {
		before[i], _ = extracted[i].SK.MarshalBinary()
	}

	sk1, invalid := AggregateSK(s, extracted, commits, id)
	requireInvalid(t, invalid)
	requireDecrypts(t, s, mpk, sk1, id)
	for i := range extracted {
		after, _ := extracted[i].SK.MarshalBinary()
		if !bytes.Equal(before[i], after) {
			t.Fatal("input share was modified")
		}
	}
	sk2, invalid := AggregateSK(s, extracted, commits, id)
	requireInvalid(t, invalid)
	if sk2 == nil || !sk2.Equal(sk1) {
		t.Fatal("second call gave a different key")
	}
}

// Run with -race.
func TestAggregateSKConcurrent(t *testing.T) {
	s, shares, mpk, id := newAggSetup(t, 5, 3)
	extracted, commits := aggInputs(s, shares, []int{1, 2, 3}, id)
	keys := make([]kyber.Point, 4)
	var wg sync.WaitGroup
	for g := range keys {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			keys[g], _ = AggregateSK(s, extracted, commits, id)
		}(g)
	}
	wg.Wait()
	for g := range keys {
		if keys[g] == nil || !isIdentityKeyFor(s, mpk, keys[g], id) {
			t.Fatalf("goroutine %d: wrong key", g)
		}
	}
}

func TestAggregateSKWithThresholdRandomized(t *testing.T) {
	const n, threshold = 7, 4
	rounds := 300
	if testing.Short() {
		rounds = 30
	}
	s := bls.NewBLS12381Suite()
	shares, mpk, vss, err := GenerateShares(n, threshold)
	if err != nil {
		t.Fatal(err)
	}
	id := []byte("randomized")
	commitOf := make([]Commitment, n+1)
	for i := uint32(1); i <= n; i++ {
		commitOf[i] = keeperCommitment(s, vss, i)
	}

	for round := 0; round < rounds; round++ {
		var keys []ExtractedKey
		var commits []Commitment
		honest := map[uint32]bool{}
		wrongIndex := map[uint32]bool{}
		badKey := map[uint32]bool{}

		for slot, slots := 0, randInt(t, 11); slot < slots; slot++ {
			k := uint32(randInt(t, n) + 1)
			other := uint32(randInt(t, n) + 1)
			key := Extract(s, shares[k-1].Value, k, id)
			switch randInt(t, 6) {
			case 1:
				key.Index = uint32(randInt(t, n+2))
			case 2:
				key.SK = s.G2().Point().Pick(s.RandomStream())
			case 3:
				key = Extract(s, shares[other-1].Value, other, id)
			case 4:
				key.SK = Extract(s, shares[other-1].Value, k, id).SK
			}
			keys = append(keys, key)
			commits = append(commits, commitOf[k])

			switch {
			case key.Index != k:
				wrongIndex[k] = true
			case key.SK.Equal(Extract(s, shares[k-1].Value, k, id).SK):
				honest[k] = true
			default:
				badKey[k] = true
			}
		}

		want := map[uint32]bool{}
		for k := range wrongIndex {
			want[k] = true
		}
		for k := range badKey {
			if !honest[k] {
				want[k] = true
			}
		}

		sk, invalid, err := AggregateSKWithThreshold(s, keys, commits, id, threshold)
		if len(honest) >= threshold {
			if err != nil || !isIdentityKeyFor(s, mpk, sk, id) {
				t.Fatalf("round %d: %d honest keepers but err=%v", round, len(honest), err)
			}
		} else if err == nil || sk != nil {
			t.Fatalf("round %d: only %d honest keepers but got a key", round, len(honest))
		}
		got := map[uint32]bool{}
		for _, k := range invalid {
			if got[k] {
				t.Fatalf("round %d: %d reported twice", round, k)
			}
			got[k] = true
		}
		if len(got) != len(want) {
			t.Fatalf("round %d: invalid=%v, want %v", round, invalid, want)
		}
		for k := range want {
			if !got[k] {
				t.Fatalf("round %d: invalid=%v, want %v", round, invalid, want)
			}
		}

		oldSK, oldInvalid := AggregateSK(s, keys, commits, id)
		if len(oldInvalid) != len(invalid) {
			t.Fatalf("round %d: AggregateSK reports %v, want %v", round, oldInvalid, invalid)
		}
		if len(honest) == 0 && oldSK != nil {
			t.Fatalf("round %d: AggregateSK returned a key with no valid share", round)
		}
		if len(honest) >= threshold && (oldSK == nil || !oldSK.Equal(sk)) {
			t.Fatalf("round %d: AggregateSK disagrees", round)
		}
	}
}
