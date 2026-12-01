package main

import (
	"main/src/api"
	"maps"
	"net/netip"
	"slices"
)

// maxFoundAddresses is the most addresses reported for one found device (the polling server's limit)
const maxFoundAddresses = 256

// scanHit is an address that answered a scan: the system group the device returned, and the device's IPv4 addresses
// (true for those on loopback interfaces), which are nil when its address table could not be read
type scanHit struct {
	address   netip.Addr
	system    api.System
	addresses map[netip.Addr]bool
}

// lists reports whether the hit's device has an address, counting the address it answered on even when its address
// table could not be read
func (h *scanHit) lists(address netip.Addr) bool {
	_, ok := h.addresses[address]

	return ok || address == h.address
}

// groupScanHits turns the addresses that answered a scan into devices, ordered by host. A router answers on every
// address it has in the scanned ranges, so two hits are the same device when each one's address is in the other's
// address table. Requiring both directions keeps apart devices that share an address, such as two routers that both
// list a VRRP gateway: the gateway answers as whichever router holds it, and the other router's own address is not in
// that router's table.
//
// Each device is polled on one of the addresses it answered on: one on a loopback interface when there is one, since
// those survive links being renumbered, otherwise the lowest. Addresses several devices list are passed over while the
// device has another, so a shared gateway address that moves between routers does not become a host.
func groupScanHits(hits []*scanHit) []api.FoundDevice {
	slices.SortFunc(hits, func(a, b *scanHit) int { return a.address.Compare(b.address) })

	byAddress := make(map[netip.Addr]int, len(hits))
	parents := make([]int, len(hits))

	for i, hit := range hits {
		byAddress[hit.address] = i
		parents[i] = i
	}

	find := func(i int) int {
		for parents[i] != i {
			parents[i] = parents[parents[i]]
			i = parents[i]
		}

		return i
	}

	for i, hit := range hits {
		for address := range hit.addresses {
			if j, ok := byAddress[address]; ok && j != i && hits[j].lists(hit.address) {
				parents[find(j)] = find(i)
			}
		}
	}

	groups := make(map[int][]*scanHit)
	listedBy := make(map[netip.Addr]map[int]struct{})

	for i, hit := range hits {
		root := find(i)
		groups[root] = append(groups[root], hit)

		for _, address := range append(slices.Collect(maps.Keys(hit.addresses)), hit.address) {
			if listedBy[address] == nil {
				listedBy[address] = make(map[int]struct{})
			}

			listedBy[address][root] = struct{}{}
		}
	}

	devices := make([]api.FoundDevice, 0, len(groups))

	for _, group := range groups {
		host := pickScanHost(group, func(address netip.Addr) bool { return len(listedBy[address]) > 1 })

		devices = append(devices, api.FoundDevice{
			Host:      host.address.String(),
			Addresses: foundDeviceAddresses(group, host.address),
			System:    host.system,
		})
	}

	slices.SortFunc(devices, func(a, b api.FoundDevice) int {
		return netip.MustParseAddr(a.Host).Compare(netip.MustParseAddr(b.Host))
	})

	return devices
}

// pickScanHost picks the hit whose address a device is polled on, from a group sorted by address: the lowest address on
// a loopback interface, else the lowest address, leaving out shared addresses unless the device answered on nothing else
func pickScanHost(group []*scanHit, shared func(netip.Addr) bool) *scanHit {
	candidates := make([]*scanHit, 0, len(group))

	for _, hit := range group {
		if !shared(hit.address) {
			candidates = append(candidates, hit)
		}
	}

	if len(candidates) < 1 {
		candidates = group
	}

	for _, candidate := range candidates {
		for _, hit := range group {
			if hit.addresses[candidate.address] {
				return candidate
			}
		}
	}

	return candidates[0]
}

// foundDeviceAddresses lists every address a device's hits report or answered on, in order, keeping host when there are
// more than maxFoundAddresses
func foundDeviceAddresses(group []*scanHit, host netip.Addr) []string {
	unique := map[netip.Addr]struct{}{host: {}}

	for _, hit := range group {
		unique[hit.address] = struct{}{}

		for address := range hit.addresses {
			unique[address] = struct{}{}
		}
	}

	sorted := slices.SortedFunc(maps.Keys(unique), func(a, b netip.Addr) int { return a.Compare(b) })

	if len(sorted) > maxFoundAddresses {
		kept := make([]netip.Addr, 0, maxFoundAddresses)
		kept = append(kept, host)

		for _, address := range sorted {
			if address != host && len(kept) < maxFoundAddresses {
				kept = append(kept, address)
			}
		}

		sorted = slices.SortedFunc(slices.Values(kept), func(a, b netip.Addr) int { return a.Compare(b) })
	}

	result := make([]string, len(sorted))

	for i, address := range sorted {
		result[i] = address.String()
	}

	return result
}
