package api

import "time"

const (
	InterfaceStatusUp             = "UP"
	InterfaceStatusDown           = "DOWN"
	InterfaceStatusTesting        = "TESTING"
	InterfaceStatusUnknown        = "UNKNOWN"
	InterfaceStatusDormant        = "DORMANT"
	InterfaceStatusNotPresent     = "NOT_PRESENT"
	InterfaceStatusLowerLayerDown = "LOWER_LAYER_DOWN"

	InterfaceTypeEthernet = "ETHERNET"
	InterfaceTypeWireless = "WIRELESS"
	InterfaceTypeLoopback = "LOOPBACK"
	InterfaceTypeVLAN     = "VLAN"
	InterfaceTypeLAG      = "LAG"
	InterfaceTypeTunnel   = "TUNNEL"
	InterfaceTypeBridge   = "BRIDGE"
	InterfaceTypePPP      = "PPP"
	InterfaceTypeVirtual  = "VIRTUAL"
	InterfaceTypeOther    = "OTHER"

	StorageTypeRAM           = "RAM"
	StorageTypeVirtualMemory = "VIRTUAL_MEMORY"
	StorageTypeFixedDisk     = "FIXED_DISK"
	StorageTypeRemovableDisk = "REMOVABLE_DISK"
	StorageTypeFlash         = "FLASH"
	StorageTypeOther         = "OTHER"

	InventoryClassChassis     = "CHASSIS"
	InventoryClassBackplane   = "BACKPLANE"
	InventoryClassContainer   = "CONTAINER"
	InventoryClassPowerSupply = "POWER_SUPPLY"
	InventoryClassFan         = "FAN"
	InventoryClassModule      = "MODULE"
	InventoryClassPort        = "PORT"
	InventoryClassStack       = "STACK"
	InventoryClassCPU         = "CPU"
	InventoryClassOther       = "OTHER"

	SNMPVersion1  = "1"
	SNMPVersion2C = "2c"
	SNMPVersion3  = "3"

	ConfigProtocolSSH    = "SSH"
	ConfigProtocolTelnet = "TELNET"
)

// DeviceList is what the poller works on until it fetches the next one: the devices assigned to it, and the subnet
// scans that are due
type DeviceList struct {
	PollerID       string   `json:"pollerID"`
	OrganizationID string   `json:"organizationID"`
	PollInterval   int      `json:"pollInterval"`
	Devices        []Device `json:"devices"`
	Scans          []Scan   `json:"scans"`
}

// Device is a device for the poller to poll. Every device gets a status poll each cycle; Discover asks for a full
// discovery instead, which also walks the tables that rarely change (neighbors, addresses, inventory, optics).
// DiscoveryRequestedAt is set while someone has asked for a rediscovery from the dashboard, and LastDiscoveredAt orders
// the queue so the devices discovered longest ago go first. PingOnly devices are only pinged, never queried over SNMP,
// and are sent without credentials. Priority marks devices that were down or unknown at their last poll, which the
// poller polls before the rest of the cycle so outages and recoveries show up sooner. ConfigBackup is only set when
// the device's configuration is due to be backed up. Addresses are the device's other IP addresses from its last
// discovery, which traps it sends from another interface are matched by.
type Device struct {
	ID                   string        `json:"_id"`
	Name                 string        `json:"name"`
	Host                 string        `json:"host"`
	Addresses            []string      `json:"addresses"`
	PingOnly             bool          `json:"pingOnly"`
	SNMP                 DeviceSNMP    `json:"snmp"`
	Discover             bool          `json:"discover"`
	DiscoveryRequestedAt *time.Time    `json:"discoveryRequestedAt"`
	LastDiscoveredAt     *time.Time    `json:"lastDiscoveredAt"`
	Priority             bool          `json:"priority"`
	ConfigBackup         *ConfigBackup `json:"configBackup"`
}

type DeviceSNMP struct {
	Port        uint16           `json:"port"`
	Credentials []SNMPCredential `json:"credentials"`
}

// SNMPCredential is one set of credentials to try, in the order the polling server sends them. ID is nil for credentials that
// belong to a single device, and set for the organization's shared credentials.
type SNMPCredential struct {
	ID              *string `json:"id"`
	Version         string  `json:"version"`
	Community       string  `json:"community"`
	Username        string  `json:"username"`
	AuthProtocol    string  `json:"authProtocol"`
	AuthPassword    string  `json:"authPassword"`
	PrivacyProtocol string  `json:"privacyProtocol"`
	PrivacyPassword string  `json:"privacyPassword"`
}

// ConfigBackup asks for a device's configuration to be read over SSH or Telnet. Platform is the ID of the command line
// to use, or empty to detect it from the ObjectID and Description (sysObjectID and sysDescr) of the last discovery.
// HostKey is the SSH host key fingerprint recorded at the first backup, which the device must still present, or empty
// to accept and record any. RequestedAt is set while someone has asked for a backup from the dashboard, and
// LastAttemptAt orders the queue so the devices backed up longest ago go first.
type ConfigBackup struct {
	Platform      string          `json:"platform"`
	ObjectID      string          `json:"objectID"`
	Description   string          `json:"description"`
	Protocol      string          `json:"protocol"`
	Port          uint16          `json:"port"`
	HostKey       string          `json:"hostKey"`
	Credentials   []CLICredential `json:"credentials"`
	RequestedAt   *time.Time      `json:"requestedAt"`
	LastAttemptAt *time.Time      `json:"lastAttemptAt"`
}

// CLICredential is one login to try, in the order the polling server sends them. ID is nil for a login that belongs
// to a single device, and set for the organization's shared logins.
type CLICredential struct {
	ID             *string `json:"id"`
	Username       string  `json:"username"`
	Password       string  `json:"password"`
	EnablePassword string  `json:"enablePassword"`
}

// ConfigResult is the outcome of backing up one device's configuration: Config on success, Error otherwise. Platform
// is the ID of the command line used, CredentialID the shared login that worked, and HostKey the SSH host key
// fingerprint the device presented (nil over Telnet, or when the connection failed before one was seen).
type ConfigResult struct {
	DeviceID     string    `json:"deviceID"`
	StartedAt    time.Time `json:"startedAt"`
	DurationMS   int64     `json:"durationMS"`
	Platform     *string   `json:"platform"`
	CredentialID *string   `json:"credentialID"`
	HostKey      *string   `json:"hostKey"`
	Config       *string   `json:"config"`
	Error        *string   `json:"error"`
}

// PollResult is the outcome of polling one device. Discovery is true for a full discovery. A status poll (false)
// reports the system details, interface status and counters, and resources only: interfaces carry just their index,
// name, speed, status and counters, and neighbors are empty, so the polling server merges it into the last discovery.
// Inventory, ForwardingTable, OSPF and BGP are nil when they were not collected (status polls, or a discovery that failed
// to read them), which leaves the stored ones alone, and empty when the device has none.
type PollResult struct {
	DeviceID        string            `json:"deviceID"`
	Discovery       bool              `json:"discovery"`
	PolledAt        time.Time         `json:"polledAt"`
	PollDurationMS  int64             `json:"pollDurationMS"`
	Online          bool              `json:"online"`
	Reachable       bool              `json:"reachable"`
	LatencyMS       *float64          `json:"latencyMS"`
	CredentialID    *string           `json:"credentialID"`
	Error           *string           `json:"error"`
	System          *System           `json:"system"`
	Interfaces      []Interface       `json:"interfaces"`
	Neighbors       []Neighbor        `json:"neighbors"`
	Inventory       []InventoryItem   `json:"inventory"`
	ForwardingTable []ForwardingEntry `json:"forwardingTable"`
	OSPF            *OSPF             `json:"ospf"`
	BGP             *BGP              `json:"bgp"`
	Resources       *Resources        `json:"resources"`
}

type System struct {
	Name            string `json:"name"`
	Description     string `json:"description"`
	ObjectID        string `json:"objectID"`
	Contact         string `json:"contact"`
	Location        string `json:"location"`
	UptimeSeconds   int64  `json:"uptimeSeconds"`
	Manufacturer    string `json:"manufacturer"`
	Model           string `json:"model"`
	SerialNumber    string `json:"serialNumber"`
	HardwareVersion string `json:"hardwareVersion"`
	FirmwareVersion string `json:"firmwareVersion"`
	SoftwareVersion string `json:"softwareVersion"`
}

type Interface struct {
	Index              int          `json:"index"`
	Name               string       `json:"name"`
	Description        string       `json:"description"`
	Alias              string       `json:"alias"`
	Type               string       `json:"type"`
	MTU                int          `json:"mtu"`
	SpeedBitsPerSecond int64        `json:"speedBitsPerSecond"`
	MACAddress         *string      `json:"macAddress"`
	AdminStatus        string       `json:"adminStatus"`
	OperStatus         string       `json:"operStatus"`
	LastChangedAt      *time.Time   `json:"lastChangedAt"`
	Addresses          []string     `json:"addresses"`
	InOctets           int64        `json:"inOctets"`
	OutOctets          int64        `json:"outOctets"`
	InDiscards         int64        `json:"inDiscards"`
	OutDiscards        int64        `json:"outDiscards"`
	InErrors           int64        `json:"inErrors"`
	OutErrors          int64        `json:"outErrors"`
	InBitsPerSecond    *int64       `json:"inBitsPerSecond"`
	OutBitsPerSecond   *int64       `json:"outBitsPerSecond"`
	Optical            *Optical     `json:"optical"`
	Transceiver        *Transceiver `json:"transceiver"`
}

// Optical holds the diagnostics of an interface's transceiver: its light levels with one value per lane (a single
// value for most optics), the alarm thresholds the transceiver defines for them when it reports any, and its
// temperature, supply voltage and laser bias current (per lane) when the device reports them.
type Optical struct {
	RxPowerDBm         []float64          `json:"rxPowerDBm"`
	TxPowerDBm         []float64          `json:"txPowerDBm"`
	RxThresholds       *OpticalThresholds `json:"rxThresholds"`
	TxThresholds       *OpticalThresholds `json:"txThresholds"`
	TemperatureCelsius *float64           `json:"temperatureCelsius"`
	VoltageVolts       *float64           `json:"voltageVolts"`
	BiasCurrentMA      []float64          `json:"biasCurrentMA"`
}

// Transceiver identifies the transceiver plugged into an interface. Type is what kind it is as the device describes
// it, such as a form factor ("SFP+") or a description ("SFP-10GBase-LR"); Model is the vendor's part number.
type Transceiver struct {
	Type            string   `json:"type"`
	Manufacturer    string   `json:"manufacturer"`
	Model           string   `json:"model"`
	SerialNumber    string   `json:"serialNumber"`
	HardwareVersion string   `json:"hardwareVersion"`
	WavelengthNM    *float64 `json:"wavelengthNM"`
}

// OpticalThresholds are the low and high alarm thresholds of a light level, shared by every lane of the transceiver.
type OpticalThresholds struct {
	LowDBm  float64 `json:"lowDBm"`
	HighDBm float64 `json:"highDBm"`
}

type Neighbor struct {
	InterfaceIndex       *int     `json:"interfaceIndex"`
	LocalPortID          string   `json:"localPortID"`
	LocalPortDescription string   `json:"localPortDescription"`
	ChassisID            string   `json:"chassisID"`
	PortID               string   `json:"portID"`
	PortDescription      string   `json:"portDescription"`
	SystemName           string   `json:"systemName"`
	SystemDescription    string   `json:"systemDescription"`
	ManagementAddresses  []string `json:"managementAddresses"`
}

// InventoryItem is a physical part of a device from ENTITY-MIB: a chassis, module, port, transceiver, power supply or
// fan. ParentIndex is the index of the item containing it (which may not be listed itself), and InterfaceIndex the
// interface it belongs to, for ports and the transceivers in them.
type InventoryItem struct {
	Index           int    `json:"index"`
	ParentIndex     *int   `json:"parentIndex"`
	Class           string `json:"class"`
	Name            string `json:"name"`
	Description     string `json:"description"`
	Manufacturer    string `json:"manufacturer"`
	Model           string `json:"model"`
	SerialNumber    string `json:"serialNumber"`
	HardwareVersion string `json:"hardwareVersion"`
	FirmwareVersion string `json:"firmwareVersion"`
	SoftwareVersion string `json:"softwareVersion"`
	InterfaceIndex  *int   `json:"interfaceIndex"`
}

// ForwardingEntry is a MAC address the device learned on one of its interfaces (its bridge forwarding database), in
// a VLAN when the device reports which one
type ForwardingEntry struct {
	MACAddress     string `json:"macAddress"`
	InterfaceIndex int    `json:"interfaceIndex"`
	VLAN           *int   `json:"vlan"`
}

// OSPF neighbor states (ospfNbrState in OSPF-MIB, ospfv3NbrState in OSPFV3-MIB)
const (
	OSPFNeighborStateDown          = "DOWN"
	OSPFNeighborStateAttempt       = "ATTEMPT"
	OSPFNeighborStateInit          = "INIT"
	OSPFNeighborStateTwoWay        = "TWO_WAY"
	OSPFNeighborStateExchangeStart = "EXCHANGE_START"
	OSPFNeighborStateExchange      = "EXCHANGE"
	OSPFNeighborStateLoading       = "LOADING"
	OSPFNeighborStateFull          = "FULL"
)

// OSPF is what a device reports of its OSPF routing, from OSPF-MIB (OSPFv2) and OSPFV3-MIB (OSPFv3): the router IDs it
// uses, and the routers it is a neighbor of
type OSPF struct {
	RouterIDs []string       `json:"routerIDs"`
	Neighbors []OSPFNeighbor `json:"neighbors"`
}

// OSPFNeighbor is a router the device is an OSPF neighbor of. Address is the neighbor's address on the shared link
// (link-local on OSPFv3), and InterfaceIndex the device's interface it is reached through, when that is known.
type OSPFNeighbor struct {
	Version        int    `json:"version"`
	RouterID       string `json:"routerID"`
	Address        string `json:"address"`
	InterfaceIndex *int   `json:"interfaceIndex"`
	State          string `json:"state"`
}

// BGP session states (bgpPeerState in BGP4-MIB, and the same values in the vendor tables)
const (
	BGPPeerStateIdle        = "IDLE"
	BGPPeerStateConnect     = "CONNECT"
	BGPPeerStateActive      = "ACTIVE"
	BGPPeerStateOpenSent    = "OPEN_SENT"
	BGPPeerStateOpenConfirm = "OPEN_CONFIRM"
	BGPPeerStateEstablished = "ESTABLISHED"
)

// BGPPeerStates names bgpPeerState values (BGP4-MIB), which the vendor tables number the same way
var BGPPeerStates = map[int64]string{
	1: BGPPeerStateIdle,
	2: BGPPeerStateConnect,
	3: BGPPeerStateActive,
	4: BGPPeerStateOpenSent,
	5: BGPPeerStateOpenConfirm,
	6: BGPPeerStateEstablished,
}

// BGP is what a device reports of its BGP sessions, from BGP4-MIB or the vendor's own tables (which also cover IPv6
// peers and 4-byte AS numbers): its AS number and BGP identifier, when known, and its peers
type BGP struct {
	LocalAS    *int64    `json:"localAS"`
	Identifier string    `json:"identifier"`
	Peers      []BGPPeer `json:"peers"`
}

// BGPPeer is one BGP session. Address and RouterID are the peer's address and BGP identifier; LocalAS is set when the
// device reports the AS it uses towards this peer. EstablishedTimeSeconds is how long the session has been established,
// or, when it is not, how long since it last was. InterfaceIndex is the device's interface on the same subnet as the
// peer, for directly connected peers.
type BGPPeer struct {
	Address                string `json:"address"`
	RouterID               string `json:"routerID"`
	LocalAddress           string `json:"localAddress"`
	RemoteAS               int64  `json:"remoteAS"`
	LocalAS                *int64 `json:"localAS"`
	State                  string `json:"state"`
	AdminEnabled           bool   `json:"adminEnabled"`
	EstablishedTimeSeconds *int64 `json:"establishedTimeSeconds"`
	Description            string `json:"description"`
	InterfaceIndex         *int   `json:"interfaceIndex"`
}

// Resources are a device's CPU load, memory and storage. MemoryUsedPercent is only set for devices that report memory
// as a percentage without sizes (TP-Link); otherwise it is worked out from the sizes.
type Resources struct {
	CPULoadPercent    *float64  `json:"cpuLoadPercent"`
	MemoryTotalBytes  *int64    `json:"memoryTotalBytes"`
	MemoryUsedBytes   *int64    `json:"memoryUsedBytes"`
	MemoryUsedPercent *float64  `json:"memoryUsedPercent"`
	Storage           []Storage `json:"storage"`
}

type Storage struct {
	Index       int    `json:"index"`
	Type        string `json:"type"`
	Description string `json:"description"`
	SizeBytes   int64  `json:"sizeBytes"`
	UsedBytes   int64  `json:"usedBytes"`
}

// Trap variable types, named after net-snmp's: STRING is an octet string of printable text, and HEX_STRING any other
// octet string, written as hex octets separated by colons. Numbers are written in decimal.
const (
	TrapVariableTypeInteger   = "INTEGER"
	TrapVariableTypeString    = "STRING"
	TrapVariableTypeHexString = "HEX_STRING"
	TrapVariableTypeOID       = "OID"
	TrapVariableTypeIPAddress = "IP_ADDRESS"
	TrapVariableTypeCounter32 = "COUNTER32"
	TrapVariableTypeGauge32   = "GAUGE32"
	TrapVariableTypeTimeTicks = "TIMETICKS"
	TrapVariableTypeCounter64 = "COUNTER64"
)

// Trap is an SNMP notification (a trap or an inform) a device sent to the poller, matched to the device by the address
// it came from. TrapOID identifies the notification (snmpTrapOID), worked out from the enterprise and trap numbers of
// SNMPv1 traps as RFC 3584 describes. Variables are the variable bindings that came with it, without sysUpTime and
// snmpTrapOID.
type Trap struct {
	DeviceID   string         `json:"deviceID"`
	ReceivedAt time.Time      `json:"receivedAt"`
	TrapOID    string         `json:"trapOID"`
	Variables  []TrapVariable `json:"variables"`
}

// TrapVariable is one variable binding of a trap: an object instance, and its value as text
type TrapVariable struct {
	OID   string `json:"oid"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Scan asks the poller to look for devices in address ranges: every address in Ranges (IPv4 subnets or single
// addresses) other than those in Exclusions is asked for its system group on Port with each of Credentials, the
// organization's shared credentials. The devices that answer are reported back in a ScanResult, and the dashboard adds
// them as devices. RequestedAt is set while someone has asked for the scan from the dashboard, and LastStartedAt
// orders the queue so the scans that ran longest ago go first.
type Scan struct {
	ID            string           `json:"_id"`
	Ranges        []string         `json:"ranges"`
	Exclusions    []string         `json:"exclusions"`
	Port          uint16           `json:"port"`
	Credentials   []SNMPCredential `json:"credentials"`
	RequestedAt   *time.Time       `json:"requestedAt"`
	LastStartedAt *time.Time       `json:"lastStartedAt"`
}

// ScanResult is the outcome of one scan: the devices that answered out of the AddressCount addresses probed, or Error
// when the scan could not run at all
type ScanResult struct {
	ScanID       string        `json:"scanID"`
	StartedAt    time.Time     `json:"startedAt"`
	DurationMS   int64         `json:"durationMS"`
	AddressCount int           `json:"addressCount"`
	Devices      []FoundDevice `json:"devices"`
	Error        *string       `json:"error"`
}

// FoundDevice is a device that answered a scan. Host is the address to poll it on, picked from the addresses it
// answered on, and Addresses are all of its IPv4 addresses (ipAddrTable) including Host, which tell whether it is a
// device the organization already monitors. System is its system group, with the manufacturer and model the poller
// recognized from it.
type FoundDevice struct {
	Host      string   `json:"host"`
	Addresses []string `json:"addresses"`
	System    System   `json:"system"`
}

type submitResultsBody struct {
	Results []PollResult `json:"results"`
}

type submitConfigResultsBody struct {
	Results []ConfigResult `json:"results"`
}

type submitTrapsBody struct {
	Traps []Trap `json:"traps"`
}

type submitScanResultsBody struct {
	Results []ScanResult `json:"results"`
}

type latestVersionResponse struct {
	Version string `json:"version"`
}
