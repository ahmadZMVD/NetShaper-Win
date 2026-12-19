package main

import (
	"encoding/json"
	"errors"
	"strings"
)

// Keep future keys across preference updates, including nested routing settings.
// A canonical string preserves UIConfig value semantics across goroutine snapshots.
type preferenceFields UIConfig

func (c *UIConfig) UnmarshalJSON(data []byte) error {
	var known preferenceFields
	if e := json.Unmarshal(data, &known); e != nil {
		return e
	}
	*c = UIConfig(known)
	var keys map[string]json.RawMessage
	if e := json.Unmarshal(data, &keys); e != nil {
		return e
	}
	for _, k := range strings.Fields("codespace_name minimize_to_tray last_account stop_policy routing_profile theme managed_transport compat_tls resolver_pool doh_endpoints flow_adapt health_confirm region_score pace_upload diagnostic_detail") {
		delete(keys, k)
	}
	if len(keys) > 0 {
		raw, e := json.Marshal(keys)
		if e != nil {
			return e
		}
		c.extensions = string(raw)
	}
	return nil
}
func (c UIConfig) MarshalJSON() ([]byte, error) {
	raw, e := json.Marshal(preferenceFields(c))
	if e != nil || c.extensions == "" {
		return raw, e
	}
	var keys map[string]json.RawMessage
	if e = json.Unmarshal([]byte(c.extensions), &keys); e != nil {
		return nil, e
	}
	if e = json.Unmarshal(raw, &keys); e != nil {
		return nil, e
	}
	return json.Marshal(keys)
}
func (c UIConfig) routes(cfg Config) (RoutingSettings, error) {
	s := DefaultRoutingSettings()
	if c.extensions != "" {
		var keys map[string]json.RawMessage
		if e := json.Unmarshal([]byte(c.extensions), &keys); e != nil {
			return s, e
		}
		if raw := keys["routing_v1"]; raw != nil {
			if e := json.Unmarshal(raw, &s); e != nil {
				return s, e
			}
		}
	}
	if cfg.HTTPPortExplicit {
		s.HTTPPort = cfg.HTTPPort
	}
	if s.SchemaVersion != 1 || !validHTTPPort(cfg, s.HTTPPort) || (s.DesiredMode != ProxyModeManual && s.DesiredMode != ProxyModeSystemProxy) {
		return s, errors.New("invalid routing configuration")
	}
	_, e := compilePolicy(s)
	return s, e
}
func (c *UIConfig) setRoutes(s RoutingSettings) error {
	keys := map[string]json.RawMessage{}
	if c.extensions != "" {
		if e := json.Unmarshal([]byte(c.extensions), &keys); e != nil {
			return e
		}
	}
	nested := map[string]json.RawMessage{}
	if v := keys["routing_v1"]; v != nil {
		if e := json.Unmarshal(v, &nested); e != nil {
			return e
		}
	}
	raw, e := json.Marshal(s)
	if e != nil {
		return e
	}
	if e = json.Unmarshal(raw, &nested); e != nil {
		return e
	}
	keys["routing_v1"], e = json.Marshal(nested)
	if e != nil {
		return e
	}
	data, e := json.Marshal(keys)
	c.extensions = string(data)
	return e
}

type routeEdit struct {
	Enabled *bool   `json:"enabled"`
	Iran    *bool   `json:"iran"`
	Custom  *string `json:"custom"`
}

func (c *SessionController) editRoutes(change routeEdit) error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	c.cfgMu.RLock()
	ui, path, cfg := c.uiCfg, c.uiCfgPath, c.baseCfg
	c.cfgMu.RUnlock()
	s, e := ui.routes(cfg)
	if e != nil {
		return errors.New("Check routing settings and listener ports.")
	}
	if change.Enabled != nil {
		s.DesiredMode = ProxyModeManual
		if *change.Enabled {
			s.DesiredMode = ProxyModeSystemProxy
		}
	}
	if change.Iran != nil {
		s.BypassIranLAN = *change.Iran
	}
	if change.Custom != nil {
		s.CustomBypass = []string{}
		for _, v := range strings.FieldsFunc(*change.Custom, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
			if v = strings.TrimSpace(v); v != "" {
				s.CustomBypass = append(s.CustomBypass, strings.ToLower(v))
			}
		}
	}
	p, e := compilePolicy(s)
	if e != nil {
		return e
	}
	persisted := s
	if cfg.HTTPPortExplicit {
		original := cfg
		original.HTTPPortExplicit = false
		if saved, err := ui.routes(original); err == nil {
			persisted.HTTPPort = saved.HTTPPort
		}
	}
	if e = ui.setRoutes(persisted); e != nil {
		return errors.New("Cannot update routing preferences.")
	}
	saved, e := SaveUIConfig(ui, path)
	if e != nil {
		return errors.New("Cannot save routing preferences.")
	}
	c.cfgMu.Lock()
	c.uiCfg, c.uiCfgPath = ui, saved
	c.cfgMu.Unlock()
	c.routes.update(s, p, change.Enabled != nil)
	c.publishSnapshotNow()
	return nil
}
