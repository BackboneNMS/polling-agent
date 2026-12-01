package main

import (
	"net/netip"
	"slices"
	"testing"
)

func addressStrings(addresses []netip.Addr) []string {
	result := make([]string, len(addresses))

	for i, address := range addresses {
		result[i] = address.String()
	}

	return result
}

func TestExpandScanRanges(t *testing.T) {
	for _, test := range []struct {
		name       string
		ranges     []string
		exclusions []string
		count      int
		first      string
		last       string
	}{
		{"subnet without network and broadcast", []string{"10.0.0.0/24"}, nil, 254, "10.0.0.1", "10.0.0.254"},
		{"any address in the subnet", []string{"10.0.0.77/24"}, nil, 254, "10.0.0.1", "10.0.0.254"},
		{"point-to-point /31 keeps both", []string{"10.0.0.4/31"}, nil, 2, "10.0.0.4", "10.0.0.5"},
		{"single address", []string{"10.0.0.9"}, nil, 1, "10.0.0.9", "10.0.0.9"},
		{"/32", []string{"10.0.0.9/32"}, nil, 1, "10.0.0.9", "10.0.0.9"},
		{"overlapping ranges counted once", []string{"10.0.0.0/24", "10.0.0.10", "10.0.0.0/25"}, nil, 254, "10.0.0.1", "10.0.0.254"},
		{"exclusions", []string{"10.0.0.0/24"}, []string{"10.0.0.0/25", "10.0.0.200"}, 126, "10.0.0.128", "10.0.0.254"},
		{"/16", []string{"172.16.0.0/16"}, nil, 65534, "172.16.0.1", "172.16.255.254"},
		{"everything excluded", []string{"10.0.0.0/30"}, []string{"10.0.0.0/24"}, 0, "", ""},
	} {
		addresses, err := expandScanRanges(test.ranges, test.exclusions)

		if err != nil {
			t.Errorf("%s: %v", test.name, err)

			continue
		}

		if len(addresses) != test.count {
			t.Errorf("%s: expected %d addresses, got %d", test.name, test.count, len(addresses))

			continue
		}

		if test.count > 0 && (addresses[0].String() != test.first || addresses[len(addresses)-1].String() != test.last) {
			t.Errorf("%s: expected %s to %s, got %s to %s", test.name, test.first, test.last, addresses[0], addresses[len(addresses)-1])
		}

		if !slices.IsSortedFunc(addresses, func(a, b netip.Addr) int { return a.Compare(b) }) {
			t.Errorf("%s: expected the addresses in order", test.name)
		}
	}
}

func TestExpandScanRangesSplitsAroundExclusions(t *testing.T) {
	addresses, err := expandScanRanges([]string{"192.168.1.0/29"}, []string{"192.168.1.3", "192.168.1.5/32"})

	if err != nil {
		t.Fatal(err)
	}

	if actual := addressStrings(addresses); !slices.Equal(actual, []string{"192.168.1.1", "192.168.1.2", "192.168.1.4", "192.168.1.6"}) {
		t.Fatalf("expected the subnet's hosts without the excluded ones, got %v", actual)
	}
}

func TestExpandScanRangesRefusesInvalidRanges(t *testing.T) {
	for _, test := range []struct {
		name       string
		ranges     []string
		exclusions []string
	}{
		{"hostname", []string{"core.example.net"}, nil},
		{"IPv6", []string{"2001:db8::/64"}, nil},
		{"bad prefix", []string{"10.0.0.0/33"}, nil},
		{"bad exclusion", []string{"10.0.0.0/24"}, []string{"10.0.0"}},
		{"too many addresses", []string{"10.0.0.0/15"}, nil},
	} {
		if _, err := expandScanRanges(test.ranges, test.exclusions); err == nil {
			t.Errorf("%s: expected an error", test.name)
		}
	}
}
