package main

import (
	"context"
	"main/src/api"
	"main/src/snmp/snmptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"
)

// startScanAgent simulates a Netonix switch that only answers the community "second", with an ordinary interface
// address, an address on a loopback interface, and 127.0.0.1
func startScanAgent(t *testing.T) *snmptest.Agent {
	t.Helper()

	conf.SNMP.Timeout = 2 * time.Second
	conf.SNMP.Retries = 0
	conf.Scans.Timeout = 500 * time.Millisecond

	agent := snmptest.StartAgent(t, map[string]gosnmp.SnmpPDU{
		"1.3.6.1.2.1.1.1.0":               snmptest.OctetString("Netonix WS-12-250-AC"),
		"1.3.6.1.2.1.1.2.0":               snmptest.ObjectID("1.3.6.1.4.1.46242"),
		"1.3.6.1.2.1.1.3.0":               snmptest.TimeTicks(8640000),
		"1.3.6.1.2.1.1.5.0":               snmptest.OctetString("tower-1-switch.example.net"),
		"1.3.6.1.2.1.4.20.1.2.10.20.0.2":  snmptest.Integer(1),
		"1.3.6.1.2.1.4.20.1.3.10.20.0.2":  snmptest.IPAddress("255.255.255.0"),
		"1.3.6.1.2.1.4.20.1.2.10.255.0.9": snmptest.Integer(3),
		"1.3.6.1.2.1.4.20.1.3.10.255.0.9": snmptest.IPAddress("255.255.255.255"),
		"1.3.6.1.2.1.4.20.1.2.127.0.0.1":  snmptest.Integer(2),
		"1.3.6.1.2.1.4.20.1.3.127.0.0.1":  snmptest.IPAddress("255.0.0.0"),
		"1.3.6.1.2.1.2.2.1.3.1":           snmptest.Integer(6),
		"1.3.6.1.2.1.2.2.1.3.2":           snmptest.Integer(24),
		"1.3.6.1.2.1.2.2.1.3.3":           snmptest.Integer(24),
	})

	agent.SetCommunity("second")

	return agent
}

func testScan(port uint16, communities ...string) api.Scan {
	scan := api.Scan{ID: "scan", Ranges: []string{"127.0.0.1"}, Port: port}

	for _, community := range communities {
		scan.Credentials = append(scan.Credentials, api.SNMPCredential{Version: api.SNMPVersion2C, Community: community})
	}

	return scan
}

func TestScanSubnetsReportsDevicesThatAnswer(t *testing.T) {
	agent := startScanAgent(t)

	result := ScanSubnets(context.Background(), testScan(agent.Port, "first", "second"))

	if result.Error != nil || result.ScanID != "scan" || result.AddressCount != 1 || len(result.Devices) != 1 {
		t.Fatalf("expected one device out of one address, got %+v", result)
	}

	device := result.Devices[0]

	if device.Host != "127.0.0.1" || !slices.Equal(device.Addresses, []string{"10.20.0.2", "10.255.0.9", "127.0.0.1"}) {
		t.Fatalf("expected the device on the address it answered on, with its interface addresses, got %+v", device)
	}

	if device.System.Name != "tower-1-switch.example.net" || device.System.Manufacturer != "Netonix" || device.System.Model != "WS-12-250-AC" {
		t.Fatalf("expected the device's system group with the vendor's manufacturer and model, got %+v", device.System)
	}
}

func TestScanSubnetsReportsNothingWithoutAnAnsweringCredential(t *testing.T) {
	agent := startScanAgent(t)

	result := ScanSubnets(context.Background(), testScan(agent.Port, "first"))

	if result.Error != nil || result.AddressCount != 1 || len(result.Devices) != 0 {
		t.Fatalf("expected no devices, got %+v", result)
	}
}

func TestScanSubnetsFailsWithoutCredentials(t *testing.T) {
	if result := ScanSubnets(context.Background(), testScan(161)); result.Error == nil || len(result.Devices) != 0 {
		t.Fatalf("expected an error, got %+v", result)
	}
}

func TestReadScanAddressesMarksLoopbacks(t *testing.T) {
	agent := startScanAgent(t)

	agent.SetCommunity("")

	addresses := readScanAddresses(agent.Client(t))

	if len(addresses) != 2 || addresses[netip.MustParseAddr("10.20.0.2")] || !addresses[netip.MustParseAddr("10.255.0.9")] {
		t.Fatalf("expected the interface address and the loopback interface's address without 127.0.0.1, got %v", addresses)
	}
}

func TestScanQueue(t *testing.T) {
	q := newWorkQueue(scans.id, scans.wants, scans.compare)
	requestedAt, lastStartedAt := time.Now(), time.Now().Add(-time.Hour)

	q.Schedule([]api.Scan{{ID: "old", LastStartedAt: &lastStartedAt}, {ID: "new"}, {ID: "requested", RequestedAt: &requestedAt, LastStartedAt: &lastStartedAt}}, time.Now())

	order := make([]string, 0)

	for _, scan := range q.pending {
		order = append(order, scan.ID)
	}

	if !slices.Equal(order, []string{"requested", "new", "old"}) {
		t.Fatalf("expected requested scans, then scans never run, then the oldest, got %v", order)
	}

	scanRetryAtMu.Lock()
	scanRetryAt["new"] = time.Now().Add(time.Hour)
	scanRetryAtMu.Unlock()

	if count := q.Schedule([]api.Scan{{ID: "new"}, {ID: "old"}}, time.Now()); count != 1 || q.pending[0].ID != "old" {
		t.Fatalf("expected a scan waiting out a failed submission to be left out, got %+v", q.pending)
	}

	conf.Scans.Enabled = false

	defer func() { conf.Scans.Enabled = true }()

	if count := q.Schedule([]api.Scan{{ID: "old"}}, time.Now()); count != 0 {
		t.Fatalf("expected no scans while scans are turned off, got %d", count)
	}
}
