package main

import (
	"context"
	"errors"
	"main/src/api"
	"main/src/snmp"
	"main/src/vendors"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/gosnmp/gosnmp"
)

const (
	// maxFoundDevices is the most devices one scan reports (the polling server's limit)
	maxFoundDevices = 16384

	// scanRetryDelay is how long a scan whose results could not be submitted waits before running again, so the
	// polling server still marking it due does not start the whole sweep over every poll cycle
	scanRetryDelay = 15 * time.Minute

	interfaceTypeSoftwareLoopback = 24
)

// scans holds the subnet scans the polling server marked due. A scan asks every address in its ranges for its system
// group with the organization's shared SNMP credentials, and the dashboard adds the devices that answer. Scans run one
// at a time in the background, each probing up to scans.concurrency addresses at once. Requested scans go first, then
// scans that never ran, then the ones that ran longest ago.
var scans = newWorkQueue(func(scan api.Scan) string { return scan.ID }, scanAllowed, compareScanPriority)

var (
	// scanRetryAt holds, by scan ID, when a scan whose results could not be submitted may run again
	scanRetryAt   = make(map[string]time.Time)
	scanRetryAtMu sync.Mutex
)

// scanAllowed reports whether a due scan can run: scans are turned on (scans.enabled), and the scan is not waiting out
// a failed submission
func scanAllowed(scan api.Scan) bool {
	if !conf.Scans.Enabled {
		return false
	}

	scanRetryAtMu.Lock()
	defer scanRetryAtMu.Unlock()

	return time.Now().After(scanRetryAt[scan.ID])
}

func compareScanPriority(a, b api.Scan) int {
	return compareRequestedThenOldest(a.RequestedAt, b.RequestedAt, a.LastStartedAt, b.LastStartedAt)
}

// RunScanWorkers runs queued scans one at a time until ctx is done, submitting each result once its scan finishes
func RunScanWorkers(ctx context.Context) {
	scans.runWorkers(ctx, "ScanSubnets", 1, runScan)
}

func runScan(ctx context.Context, scan api.Scan) {
	result := ScanSubnets(ctx, scan)

	if ctx.Err() != nil {
		return
	}

	if err := client.SubmitScanResults(ctx, []api.ScanResult{result}); err != nil {
		logger.Error("Failed to submit scan results to polling server", "scan", scan.ID, "error", err)

		scanRetryAtMu.Lock()
		scanRetryAt[scan.ID] = time.Now().Add(scanRetryDelay)
		scanRetryAtMu.Unlock()

		return
	}

	attributes := []any{"scan", scan.ID, "ranges", scan.Ranges, "duration", (time.Duration(result.DurationMS) * time.Millisecond).String()}

	if result.Error != nil {
		logger.Warn("Failed to scan subnets", append(attributes, "error", *result.Error)...)
	} else {
		logger.Info("Scanned subnets", append(attributes, "addresses", result.AddressCount, "devicesFound", len(result.Devices))...)
	}
}

// ScanSubnets probes every address in a scan's ranges and reports the devices that answered SNMP
func ScanSubnets(ctx context.Context, scan api.Scan) api.ScanResult {
	startedAt := time.Now()

	result := api.ScanResult{ScanID: scan.ID, StartedAt: startedAt, Devices: make([]api.FoundDevice, 0)}

	fail := func(err error) api.ScanResult {
		result.DurationMS = time.Since(startedAt).Milliseconds()
		result.Error = PointerOf(TruncateString(err.Error(), maxErrorLength))

		return result
	}

	addresses, err := expandScanRanges(scan.Ranges, scan.Exclusions)

	if err != nil {
		return fail(err)
	}

	if len(scan.Credentials) < 1 {
		return fail(errors.New("there are no shared SNMP credentials to try"))
	}

	result.AddressCount = len(addresses)
	result.Devices = groupScanHits(probeScanAddresses(ctx, scan, addresses))

	if len(result.Devices) > maxFoundDevices {
		logger.Warn("Scan found more devices than can be reported, reporting the lowest addresses", "scan", scan.ID, "devicesFound", len(result.Devices), "reported", maxFoundDevices)

		result.Devices = result.Devices[:maxFoundDevices]
	}

	result.DurationMS = time.Since(startedAt).Milliseconds()

	return result
}

// probeScanAddresses probes addresses, up to scans.concurrency at a time, and returns the ones that answered
func probeScanAddresses(ctx context.Context, scan api.Scan, addresses []netip.Addr) []*scanHit {
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		hits  = make([]*scanHit, 0)
		slots = make(chan struct{}, conf.Scans.Concurrency)
	)

dispatch:
	for _, address := range addresses {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			break dispatch
		}

		wg.Go(func() {
			defer func() { <-slots }()

			var hit *scanHit

			RunRecovered("ProbeScanAddress", func() { hit = probeScanAddress(ctx, scan, address) })

			if hit != nil {
				mu.Lock()
				hits = append(hits, hit)
				mu.Unlock()
			}
		})
	}

	wg.Wait()

	return hits
}

// probeScanAddress asks an address for its system group and, when it answers one of the scan's credentials, reads the
// device's IPv4 addresses. Returns nil when nothing answered.
func probeScanAddress(ctx context.Context, scan api.Scan, address netip.Addr) *scanHit {
	client, system := connectScanCredential(ctx, scan, address)

	if client == nil {
		return nil
	}

	defer client.Conn.Close()

	vendor := vendors.Identify(system.ObjectID)

	// Something answered, so the rest is read like a poll: within the vendor's request limits, with the usual timeout
	// and retries
	snmp.ApplyLimits(client, vendor.Limits())
	client.Timeout, client.Retries = conf.SNMP.Timeout, conf.SNMP.Retries

	system.Manufacturer = vendor.Name

	if vendor.Model != nil {
		system.Model = vendor.Model(system.Description)
	}

	return &scanHit{address: address, system: *system, addresses: readScanAddresses(client)}
}

// connectScanCredential asks an address for its system group with every credential at once rather than one after
// another, since most addresses in a scan answer none of them and agents silently drop requests with a credential they
// do not know, so each would cost another timeout. Returns a client for the first credential in order that was
// answered, or nil when none was.
func connectScanCredential(ctx context.Context, scan api.Scan, address netip.Addr) (*gosnmp.GoSNMP, *api.System) {
	clients := make([]*gosnmp.GoSNMP, len(scan.Credentials))
	systems := make([]*api.System, len(scan.Credentials))

	var wg sync.WaitGroup

	for i, credential := range scan.Credentials {
		wg.Go(func() {
			client, err := NewSNMPClient(ctx, address.String(), scan.Port, credential)

			if err != nil {
				return
			}

			client.Timeout, client.Retries = conf.Scans.Timeout, 0

			if err = client.Connect(); err != nil {
				return
			}

			system, err := collectSystem(client)

			if err != nil {
				client.Conn.Close()

				return
			}

			clients[i], systems[i] = client, system
		})
	}

	wg.Wait()

	var (
		chosen *gosnmp.GoSNMP
		system *api.System
	)

	for i, candidate := range clients {
		switch {
		case candidate == nil:
		case chosen == nil:
			chosen, system = candidate, systems[i]
		default:
			candidate.Conn.Close()
		}
	}

	return chosen, system
}

// readScanAddresses reads a device's IPv4 addresses (ipAddrTable), marking those on loopback interfaces (ifType
// softwareLoopback). Returns nil when the table cannot be read or is empty.
func readScanAddresses(client *gosnmp.GoSNMP) map[netip.Addr]bool {
	byInterface, err := collectIPAddresses(client)

	if err != nil || len(byInterface) < 1 {
		return nil
	}

	indexes := slices.Sorted(maps.Keys(byInterface))
	oids := make([]string, len(indexes))

	for i, index := range indexes {
		oids[i] = oidInterfaceEntry + ".3." + strconv.Itoa(index)
	}

	// Without the interface types, every address is treated as one on an ordinary interface
	types, err := snmp.GetRow(client, oids...)

	if err != nil {
		types = snmp.Row{}
	}

	addresses := make(map[netip.Addr]bool)

	for i, index := range indexes {
		loopback := types.Int(i) == interfaceTypeSoftwareLoopback

		for _, text := range byInterface[index] {
			prefix, err := netip.ParsePrefix(text)

			// Loopback (127.0.0.0/8) and link-local addresses repeat from device to device, so they identify nothing
			if err != nil || prefix.Addr().IsLoopback() || prefix.Addr().IsLinkLocalUnicast() || prefix.Addr().IsUnspecified() {
				continue
			}

			addresses[prefix.Addr()] = addresses[prefix.Addr()] || loopback
		}
	}

	return addresses
}
