package main

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
)

// maxScanAddresses is the most addresses one scan probes, which the dashboard also enforces when a scan is saved
const maxScanAddresses = 65536

// addressInterval is an inclusive range of IPv4 addresses, as 32-bit numbers
type addressInterval struct {
	start, end uint32
}

// expandScanRanges lists the addresses a scan probes, in order: every address in its ranges (IPv4 subnets such as
// 10.0.0.0/24, or single addresses) except the network and broadcast addresses of subnets larger than a /31, and except
// the addresses in its exclusions. The dashboard counts addresses the same way when a scan is saved
// (countScanAddresses), so the two must stay in step.
func expandScanRanges(ranges, exclusions []string) ([]netip.Addr, error) {
	included := make([]addressInterval, 0, len(ranges))

	for _, text := range ranges {
		interval, prefixLength, err := parseAddressInterval(text)

		if err != nil {
			return nil, err
		}

		if prefixLength <= 30 {
			interval.start++
			interval.end--
		}

		included = append(included, interval)
	}

	excluded := make([]addressInterval, 0, len(exclusions))

	for _, text := range exclusions {
		interval, _, err := parseAddressInterval(text)

		if err != nil {
			return nil, err
		}

		excluded = append(excluded, interval)
	}

	remaining := subtractIntervals(mergeIntervals(included), mergeIntervals(excluded))
	count := 0

	for _, interval := range remaining {
		if count += int(interval.end-interval.start) + 1; count > maxScanAddresses {
			return nil, fmt.Errorf("the ranges hold more than %d addresses", maxScanAddresses)
		}
	}

	addresses := make([]netip.Addr, 0, count)

	for _, interval := range remaining {
		for value := uint64(interval.start); value <= uint64(interval.end); value++ {
			addresses = append(addresses, addressFromUint32(uint32(value)))
		}
	}

	return addresses, nil
}

// parseAddressInterval reads an IPv4 subnet (address/prefix length, from any address in it) or a single address,
// returning every address it covers and its prefix length, which is 32 for a single address
func parseAddressInterval(text string) (addressInterval, int, error) {
	text = strings.TrimSpace(text)

	if strings.Contains(text, "/") {
		prefix, err := netip.ParsePrefix(text)

		if err != nil || !prefix.Addr().Is4() {
			return addressInterval{}, 0, fmt.Errorf("%q is not an IPv4 subnet", text)
		}

		start := addressToUint32(prefix.Masked().Addr())

		return addressInterval{start: start, end: start | math.MaxUint32>>prefix.Bits()}, prefix.Bits(), nil
	}

	address, err := netip.ParseAddr(text)

	if err != nil || !address.Is4() {
		return addressInterval{}, 0, fmt.Errorf("%q is not an IPv4 address", text)
	}

	value := addressToUint32(address)

	return addressInterval{start: value, end: value}, 32, nil
}

// mergeIntervals sorts intervals and joins the ones that overlap or touch
func mergeIntervals(intervals []addressInterval) []addressInterval {
	sorted := slices.Clone(intervals)

	slices.SortFunc(sorted, func(a, b addressInterval) int { return cmp.Compare(a.start, b.start) })

	merged := make([]addressInterval, 0, len(sorted))

	for _, interval := range sorted {
		if last := len(merged) - 1; last >= 0 && uint64(interval.start) <= uint64(merged[last].end)+1 {
			merged[last].end = max(merged[last].end, interval.end)

			continue
		}

		merged = append(merged, interval)
	}

	return merged
}

// subtractIntervals removes the addresses in excluded from included, both merged and sorted
func subtractIntervals(included, excluded []addressInterval) []addressInterval {
	result := make([]addressInterval, 0, len(included))

	for _, interval := range included {
		start, end := uint64(interval.start), uint64(interval.end)

		for _, exclusion := range excluded {
			if uint64(exclusion.end) < start || uint64(exclusion.start) > end {
				continue
			}

			if uint64(exclusion.start) > start {
				result = append(result, addressInterval{start: uint32(start), end: exclusion.start - 1})
			}

			start = uint64(exclusion.end) + 1
		}

		if start <= end {
			result = append(result, addressInterval{start: uint32(start), end: uint32(end)})
		}
	}

	return result
}

func addressToUint32(address netip.Addr) uint32 {
	octets := address.As4()

	return binary.BigEndian.Uint32(octets[:])
}

func addressFromUint32(value uint32) netip.Addr {
	var octets [4]byte

	binary.BigEndian.PutUint32(octets[:], value)

	return netip.AddrFrom4(octets)
}
