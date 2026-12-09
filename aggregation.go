package distIBE

import (
	"errors"
	"fmt"

	"github.com/drand/kyber"
	"github.com/drand/kyber/pairing"
)

// AggregateSK combines the shares that verify against the trusted commitment at
// the same position, using each index once. It returns the indices of slots whose
// share claimed another index or that have no valid share.
//
// Deprecated: it does not check the threshold; use AggregateSKWithThreshold.
func AggregateSK(s pairing.Suite, receivedShares []ExtractedKey, commitments []Commitment, id []byte) (kyber.Point, []uint32) {
	validShare, valid, invalid, err := verifyShares(s, receivedShares, commitments, id)
	if err != nil {
		return nil, []uint32{}
	}
	if len(validShare) == 0 {
		return nil, invalid
	}

	SkShares := []kyber.Point{}
	for _, r := range validShare {

		processedShare := processSK(s, r, valid)
		SkShares = append(SkShares, processedShare.SK)
	}

	SK := aggregate(SkShares...)
	return SK, invalid
}


func AggregateSKWithThreshold(s pairing.Suite, receivedShares []ExtractedKey, commitments []Commitment, id []byte, threshold uint32) (kyber.Point, []uint32, error) {
	if threshold == 0 {
		return nil, nil, errors.New("threshold must be at least 1")
	}
	if len(receivedShares) != len(commitments) {
		return nil, nil, fmt.Errorf("got %d shares but %d commitments", len(receivedShares), len(commitments))
	}

	validShare, valid, invalid, err := verifyShares(s, receivedShares, commitments, id)
	if err != nil {
		return nil, nil, err
	}
	if uint64(len(valid)) < uint64(threshold) {
		return nil, invalid, fmt.Errorf("only %d valid shares, need %d", len(valid), threshold)
	}

	sk := s.G2().Point().Null()
	for _, share := range validShare {
		coeff := LagrangeCoefficient(s, share.Index, valid)
		sk.Add(sk, s.G2().Point().Mul(coeff, share.SK))
	}
	return sk, invalid, nil
}


func verifyShares(s pairing.Suite, receivedShares []ExtractedKey, commitments []Commitment, id []byte) ([]ExtractedKey, []uint32, []uint32, error) {
	if len(commitments) < len(receivedShares) {
		return nil, nil, nil, fmt.Errorf("got %d shares but only %d commitments", len(receivedShares), len(commitments))
	}
	hG2, ok := s.G2().Point().(kyber.HashablePoint)
	if !ok {
		return nil, nil, nil, errors.New("point needs to implement `kyber.HashablePoint`")
	}
	Qid := hG2.Hash(id)

	valid := []uint32{}
	validShare := []ExtractedKey{}
	verified := make([]bool, len(receivedShares))
	accepted := map[uint32]bool{}

	for i := range receivedShares {
		c := commitments[i]
		if !VerifyShare(s, c, receivedShares[i], Qid) {
			continue
		}
		verified[i] = true
		if accepted[c.Index] {
			continue // duplicate of an accepted share
		}
		accepted[c.Index] = true
		valid = append(valid, c.Index)
		validShare = append(validShare, ExtractedKey{SK: receivedShares[i].SK, Index: c.Index})
	}

	invalid := []uint32{}
	reported := map[uint32]bool{}
	for i := range receivedShares {
		index := commitments[i].Index
		if verified[i] || reported[index] {
			continue
		}
		if receivedShares[i].Index != index || !accepted[index] {
			reported[index] = true
			invalid = append(invalid, index)
		}
	}
	return validShare, valid, invalid, nil
}

func processSK(suite pairing.Suite, share ExtractedKey, S []uint32) ExtractedKey {

	lagrangeCoef := LagrangeCoefficient(suite, share.Index, S)
	idenityKey := share.SK.Mul(lagrangeCoef, share.SK)
	return ExtractedKey{idenityKey, share.Index}
}

func aggregate(keys ...kyber.Point) kyber.Point {
	var sk = keys[0]
	for _, key := range keys {

		if key != sk {
			sk.Add(sk, key)
		}
	}

	return sk
}
