package campaign

import (
	"errors"
	"sort"

	core "github.com/kosmazlabs/smsforge/internal/integrations"
)

type VariantWeight struct {
	VariantID string
	Weight    uint32
}

func AssignVariant(tenantID, campaignID, recipientToken string, variants []VariantWeight) (string, error) {
	if tenantID == "" || campaignID == "" || recipientToken == "" || len(variants) < 2 {
		return "", ErrInvalidSnapshot
	}
	ordered := append([]VariantWeight(nil), variants...)
	sort.Slice(ordered, func(left, right int) bool { return ordered[left].VariantID < ordered[right].VariantID })
	total := uint64(0)
	for index, variant := range ordered {
		if variant.VariantID == "" || variant.Weight == 0 || (index > 0 && ordered[index-1].VariantID == variant.VariantID) {
			return "", errors.New("campaign: invalid variant weights")
		}
		total += uint64(variant.Weight)
	}
	if total > 1_000_000 {
		return "", errors.New("campaign: invalid variant weights")
	}
	hash := core.HashCanonical(tenantID, campaignID, recipientToken)
	var number uint64
	for index := 0; index < 16; index++ {
		nibble := hash[index]
		number <<= 4
		switch {
		case nibble >= '0' && nibble <= '9':
			number += uint64(nibble - '0')
		case nibble >= 'a' && nibble <= 'f':
			number += uint64(nibble-'a') + 10
		}
	}
	bucket := number % total
	accumulator := uint64(0)
	for _, variant := range ordered {
		accumulator += uint64(variant.Weight)
		if bucket < accumulator {
			return variant.VariantID, nil
		}
	}
	return "", ErrInvalidSnapshot
}
