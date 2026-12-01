package main

import (
	"fmt"
	"main/src/api"
	"net/netip"
	"slices"
	"testing"
)

// testHit is an address that answered as the device named name, with its address table (addresses on loopback
// interfaces marked with a trailing "*"), or no table when none are given
func testHit(address, name string, table ...string) *scanHit {
	hit := &scanHit{address: netip.MustParseAddr(address), system: api.System{Name: name}}

	if len(table) > 0 {
		hit.addresses = make(map[netip.Addr]bool)

		for _, entry := range table {
			loopback := entry[len(entry)-1] == '*'

			if loopback {
				entry = entry[:len(entry)-1]
			}

			hit.addresses[netip.MustParseAddr(entry)] = loopback
		}
	}

	return hit
}

func TestGroupScanHitsJoinsTheAddressesOfOneDevice(t *testing.T) {
	routerTable := []string{"10.0.0.1*", "10.0.1.1", "10.0.2.1"}

	devices := groupScanHits([]*scanHit{
		testHit("10.0.2.1", "router", routerTable...),
		testHit("10.0.1.2", "switch"),
		testHit("10.0.0.1", "router", routerTable...),
		testHit("10.0.1.1", "router", routerTable...),
	})

	if len(devices) != 2 {
		t.Fatalf("expected the router and the switch, got %+v", devices)
	}

	router, device := devices[0], devices[1]

	if router.Host != "10.0.0.1" || router.System.Name != "router" || !slices.Equal(router.Addresses, []string{"10.0.0.1", "10.0.1.1", "10.0.2.1"}) {
		t.Fatalf("expected the router polled on its loopback address with all of its addresses, got %+v", router)
	}

	if device.Host != "10.0.1.2" || !slices.Equal(device.Addresses, []string{"10.0.1.2"}) {
		t.Fatalf("expected the switch without an address table on the address it answered on, got %+v", device)
	}
}

func TestGroupScanHitsPicksTheLowestAddressWithoutALoopback(t *testing.T) {
	table := []string{"10.0.9.1", "10.0.3.1"}

	devices := groupScanHits([]*scanHit{testHit("10.0.9.1", "router", table...), testHit("10.0.3.1", "router", table...)})

	if len(devices) != 1 || devices[0].Host != "10.0.3.1" {
		t.Fatalf("expected one device polled on its lowest address, got %+v", devices)
	}
}

// Two routers share the gateway address 10.0.5.1 (VRRP), which answers as whichever router holds it
func TestGroupScanHitsKeepsDevicesSharingAnAddressApart(t *testing.T) {
	devices := groupScanHits([]*scanHit{
		testHit("10.0.5.1", "first", "10.0.5.1", "10.0.5.2"),
		testHit("10.0.5.2", "first", "10.0.5.1", "10.0.5.2"),
		testHit("10.0.5.3", "second", "10.0.5.1", "10.0.5.3"),
	})

	if len(devices) != 2 {
		t.Fatalf("expected two devices, got %+v", devices)
	}

	if devices[0].Host != "10.0.5.2" || devices[0].System.Name != "first" {
		t.Fatalf("expected the router holding the gateway polled on its own address, got %+v", devices[0])
	}

	if devices[1].Host != "10.0.5.3" || devices[1].System.Name != "second" {
		t.Fatalf("expected the other router kept apart on its own address, got %+v", devices[1])
	}
}

func TestGroupScanHitsLimitsAddressesKeepingTheHost(t *testing.T) {
	table := []string{"10.200.0.1"}

	for i := range 300 {
		table = append(table, fmt.Sprintf("10.100.%d.%d", i/250, i%250+1))
	}

	devices := groupScanHits([]*scanHit{testHit("10.200.0.1", "router", table...)})

	if len(devices) != 1 || len(devices[0].Addresses) != maxFoundAddresses || !slices.Contains(devices[0].Addresses, "10.200.0.1") {
		t.Fatalf("expected %d addresses including the host, got %d", maxFoundAddresses, len(devices[0].Addresses))
	}
}
