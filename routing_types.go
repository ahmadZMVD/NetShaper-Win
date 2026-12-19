package main

type ProxyMode string

const (
	ProxyModeManual      ProxyMode = "manual"
	ProxyModeSystemProxy ProxyMode = "system_proxy"
)

type ProxyHealthCode string

const (
	ProxyHealthIdle            ProxyHealthCode = "idle"
	ProxyHealthReadyManual     ProxyHealthCode = "ready_manual"
	ProxyHealthActiveSysProxy  ProxyHealthCode = "active_sysproxy"
	ProxyHealthPendingUpstream ProxyHealthCode = "pending_upstream"
	ProxyHealthDegradedUp      ProxyHealthCode = "degraded_upstream"
	ProxyHealthFaultListener   ProxyHealthCode = "fault_listener"
	ProxyHealthFaultPortBusy   ProxyHealthCode = "fault_port_conflict"
	ProxyHealthFaultWinINet    ProxyHealthCode = "fault_wininet_drift"
	ProxyHealthForeignProxy    ProxyHealthCode = "foreign_proxy_conflict"
)

type RoutingSettings struct {
	SchemaVersion int       `json:"schema_version"`
	DesiredMode   ProxyMode `json:"desired_mode"`
	HTTPPort      uint16    `json:"http_port"`
	BypassIranLAN bool      `json:"bypass_iran_lan"`
	CustomBypass  []string  `json:"custom_bypass"`
}

func DefaultRoutingSettings() RoutingSettings {
	return RoutingSettings{1, ProxyModeManual, 1084, true, []string{}}
}

type ProxyHealthSnapshot struct {
	DesiredMode       ProxyMode       `json:"desiredMode"`
	EffectiveMode     ProxyMode       `json:"effectiveMode"`
	HTTPAddr          string          `json:"httpAddr"`
	SOCKSAddr         string          `json:"socksAddr"`
	HealthCode        ProxyHealthCode `json:"healthCode"`
	HealthLabel       string          `json:"healthLabel"`
	IsFault           bool            `json:"isFault"`
	CanQuickReset     bool            `json:"canQuickReset"`
	ListenerAlive     bool            `json:"listenerAlive"`
	WinINetOwned      bool            `json:"wininetOwned"`
	BypassIranLAN     bool            `json:"bypassIranLan"`
	DirectFlows       uint64          `json:"directFlows"`
	TunneledFlows     uint64          `json:"tunneledFlows"`
	ActiveHTTPConns   int64           `json:"activeHttpConns"`
	LastFaultAtUnix   int64           `json:"lastFaultAtUnix,omitempty"`
	ForeignProxyFound bool            `json:"foreignProxyFound,omitempty"`
}
type RouteAction uint8

const (
	RouteActionTunnel RouteAction = iota
	RouteActionDirect
	RouteActionDenyLoop
)

type RouteDecision struct {
	Action RouteAction
	Reason string
}
type BypassMatcher interface {
	Decide(string, uint16, []uint16) RouteDecision
}
type SettingValue struct {
	Present bool   `json:"present"`
	Kind    uint32 `json:"kind"`
	Value   string `json:"value"`
}
type ProxyVector struct {
	ProxyEnable   SettingValue `json:"proxy_enable"`
	ProxyServer   SettingValue `json:"proxy_server"`
	ProxyOverride SettingValue `json:"proxy_override"`
	AutoConfigURL SettingValue `json:"auto_config_url"`
	WinINetFlags  uint32       `json:"wininet_flags"`
	CapturedValid bool         `json:"captured_valid"`
	// Effective LAN settings may differ from the raw Internet Settings values.
	EffectiveServer string `json:"effective_server"`
	EffectiveBypass string `json:"effective_bypass"`
	EffectivePAC    string `json:"effective_pac"`
}
type SystemProxySnapshot struct {
	SchemaVersion uint32      `json:"schema_version"`
	OwnerPID      uint32      `json:"owner_pid"`
	OwnerBirth    uint64      `json:"owner_birth"`
	Generation    uint64      `json:"generation"`
	OwnedByApp    bool        `json:"owned_by_app"`
	Phase         string      `json:"phase"`
	CapturedAtUTC string      `json:"captured_at_utc"`
	Original      ProxyVector `json:"original"`
	Applied       ProxyVector `json:"applied"`
}
type WinINetStore interface {
	ReadVector() (ProxyVector, error)
	ApplyProxy(server, bypass string) error
	RestoreVector(ProxyVector) error
	NotifyChanged() error
}
