// Package config owns host daemon policy and workload minimum requirements.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sloth/sady/internal/daemon/sensor/canary"
	"github.com/sloth/sady/internal/spec"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Socket       string    `yaml:"socket"`
	SocketGID    *int      `yaml:"socket_gid,omitempty"`
	StateDir     string    `yaml:"state_dir"`
	AllowedUsers []uint32  `yaml:"allowed_users"`
	Stores       []Store   `yaml:"stores"`
	Launch       Launch    `yaml:"launch"`
	Sources      Sources   `yaml:"sources"`
	Canary       Canary    `yaml:"canary"`
	Collector    Collector `yaml:"collector"`
	Interdict    Interdict `yaml:"interdict"`
}

// A store is configured by the operator, never selected by a client path.
type Store struct {
	ID       string `yaml:"id"`
	OwnerUID uint32 `yaml:"owner_uid"`
	Kind     string `yaml:"kind"`   // rootless or rootful
	Socket   string `yaml:"socket"` // Podman API endpoint, for later inspection
}

type Launch struct {
	OnDaemonAbsent           string `yaml:"on_daemon_absent"`
	RequireContinuousEvents  bool   `yaml:"require_continuous_events"`
	RequireEventTime         bool   `yaml:"require_event_time"`
	RequireCanaryAttribution bool   `yaml:"require_canary_attribution"`
	RequireRemoteDelivery    bool   `yaml:"require_remote_delivery"`
}

type Sources struct {
	AuditManage bool     `yaml:"audit_manage"`
	NftManage   bool     `yaml:"nft_manage"`
	Prefer      []string `yaml:"prefer"`
	FalcoJSON   string   `yaml:"falco_json,omitempty"`
}

type Canary struct {
	Enabled          bool          `yaml:"enabled"`
	Paths            []string      `yaml:"paths"`
	Mode             string        `yaml:"mode,omitempty"`
	PermissionAction string        `yaml:"permission_action,omitempty"`
	FailurePolicy    string        `yaml:"failure_policy,omitempty"`
	ResponseDeadline spec.Duration `yaml:"response_deadline,omitempty"`
	RotateEvery      spec.Duration `yaml:"rotate_every,omitempty"`
	RetainFor        spec.Duration `yaml:"retain_for,omitempty"`
}

func (c Canary) Options() canary.Options {
	return canary.Options{Paths: c.Paths, Mode: c.Mode, PermissionAction: c.PermissionAction, FailurePolicy: c.FailurePolicy, ResponseDeadline: c.ResponseDeadline.Duration, RotateEvery: c.RotateEvery.Duration, RetainFor: c.RetainFor.Duration}
}

type Collector struct {
	URL           string        `yaml:"url"`
	TokenFile     string        `yaml:"token_file,omitempty"`
	CAFile        string        `yaml:"ca_file,omitempty"`
	Heartbeat     spec.Duration `yaml:"heartbeat"`
	MaxSpoolBytes int64         `yaml:"max_spool_bytes"`
}

type Interdict struct {
	Action                   string   `yaml:"action"`
	AutoRules                []string `yaml:"auto_rules"`
	RequireConfirmedIdentity bool     `yaml:"require_confirmed_identity"`
}

func Load(path string) (Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var c Config
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("parse daemon config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c Config) Validate() error {
	var errs []error
	if !filepath.IsAbs(c.Socket) || filepath.Clean(c.Socket) != c.Socket {
		errs = append(errs, errors.New("socket must be a clean absolute path"))
	}
	if !filepath.IsAbs(c.StateDir) || filepath.Clean(c.StateDir) != c.StateDir {
		errs = append(errs, errors.New("state_dir must be a clean absolute path"))
	}
	if c.SocketGID != nil && *c.SocketGID < 0 {
		errs = append(errs, errors.New("socket_gid must be nonnegative"))
	}
	if len(c.AllowedUsers) == 0 {
		errs = append(errs, errors.New("allowed_users must not be empty"))
	}
	allowed := map[uint32]bool{}
	for _, uid := range c.AllowedUsers {
		if allowed[uid] {
			errs = append(errs, fmt.Errorf("duplicate allowed user %d", uid))
		}
		allowed[uid] = true
	}
	ids := map[string]bool{}
	for _, s := range c.Stores {
		if s.ID == "" || strings.ContainsAny(s.ID, "/ \t\n") || ids[s.ID] {
			errs = append(errs, fmt.Errorf("invalid or duplicate store id %q", s.ID))
		}
		ids[s.ID] = true
		if !allowed[s.OwnerUID] {
			errs = append(errs, fmt.Errorf("store %q owner is not allowed", s.ID))
		}
		if s.Kind != "rootless" && s.Kind != "rootful" {
			errs = append(errs, fmt.Errorf("store %q kind must be rootless or rootful", s.ID))
		}
		if s.Kind == "rootful" && s.OwnerUID != 0 {
			errs = append(errs, fmt.Errorf("rootful store %q must belong to uid 0", s.ID))
		}
		if !filepath.IsAbs(s.Socket) || filepath.Clean(s.Socket) != s.Socket {
			errs = append(errs, fmt.Errorf("store %q socket must be a clean absolute path", s.ID))
		}
	}
	if len(c.Stores) == 0 {
		errs = append(errs, errors.New("at least one Podman store is required"))
	}
	if c.Launch.OnDaemonAbsent != "warn_local" && c.Launch.OnDaemonAbsent != "refuse" {
		errs = append(errs, errors.New("launch.on_daemon_absent must be warn_local or refuse"))
	}
	seen := map[string]bool{}
	if c.Sources.FalcoJSON != "" && (!filepath.IsAbs(c.Sources.FalcoJSON) || filepath.Clean(c.Sources.FalcoJSON) != c.Sources.FalcoJSON) {
		errs = append(errs, errors.New("sources.falco_json must be a clean absolute path"))
	}
	for _, source := range c.Sources.Prefer {
		if source != "ebpf" && source != "external_sensor" && source != "audit" && source != "poll" {
			errs = append(errs, fmt.Errorf("unknown source %q", source))
		}
		if seen[source] {
			errs = append(errs, fmt.Errorf("duplicate source %q", source))
		}
		seen[source] = true
	}
	for _, path := range c.Canary.Paths {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			errs = append(errs, fmt.Errorf("canary path %q must be clean and absolute", path))
		}
	}
	if c.Canary.Enabled {
		if err := c.Canary.Options().Validate(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.Collector.URL != "" {
		u, err := url.Parse(c.Collector.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			errs = append(errs, errors.New("collector.url must be an https endpoint without credentials or fragment"))
		}
		if !filepath.IsAbs(c.Collector.TokenFile) || filepath.Clean(c.Collector.TokenFile) != c.Collector.TokenFile {
			errs = append(errs, errors.New("collector.token_file must be a clean absolute path when configured"))
		}
		if c.Collector.MaxSpoolBytes < 64<<10 {
			errs = append(errs, errors.New("collector.max_spool_bytes must be at least 65536 when configured"))
		}
		if c.Collector.Heartbeat.Duration < time.Second {
			errs = append(errs, errors.New("collector.heartbeat must be at least one second"))
		}
	}
	if c.Collector.CAFile != "" && (!filepath.IsAbs(c.Collector.CAFile) || filepath.Clean(c.Collector.CAFile) != c.Collector.CAFile) {
		errs = append(errs, errors.New("collector.ca_file must be a clean absolute path"))
	}
	if c.Collector.Heartbeat.Duration < 0 || (c.Collector.URL != "" && c.Collector.Heartbeat.Duration <= 0) {
		errs = append(errs, errors.New("collector.heartbeat must be positive when a collector is configured"))
	}
	if c.Collector.MaxSpoolBytes < 0 {
		errs = append(errs, errors.New("collector.max_spool_bytes must be nonnegative"))
	}
	if c.Interdict.Action != "log" && c.Interdict.Action != "freeze" && c.Interdict.Action != "kill" {
		errs = append(errs, errors.New("interdict.action must be log, freeze or kill"))
	}
	if c.Interdict.Action != "log" && !c.Interdict.RequireConfirmedIdentity {
		errs = append(errs, errors.New("automatic action requires confirmed identity"))
	}
	for _, rule := range c.Interdict.AutoRules {
		if rule != "canary.access" && rule != "boundary.host_namespace" {
			errs = append(errs, fmt.Errorf("interdict.auto_rules contains unsupported rule %q", rule))
		}
	}
	return errors.Join(errs...)
}

func (c Config) Store(id string) (Store, bool) {
	for _, s := range c.Stores {
		if s.ID == id {
			return s, true
		}
	}
	return Store{}, false
}

func (c Config) Allows(uid uint32) bool {
	for _, allowed := range c.AllowedUsers {
		if allowed == uid {
			return true
		}
	}
	return false
}

// EffectiveRequirements forms the union of host and workload minimums.
func (c Config) EffectiveRequirements(workload spec.DaemonRequirements) spec.DaemonRequirements {
	out := workload
	out.ContinuousEvents = out.ContinuousEvents || c.Launch.RequireContinuousEvents
	out.EventTime = out.EventTime || c.Launch.RequireEventTime || out.ContinuousEvents
	out.CanaryAttribution = out.CanaryAttribution || c.Launch.RequireCanaryAttribution
	out.RemoteDelivery = out.RemoteDelivery || c.Launch.RequireRemoteDelivery
	out.Required = out.Required || c.Launch.OnDaemonAbsent == "refuse" || out.EventTime || out.CanaryAttribution || out.RemoteDelivery
	return out
}

func Strict(r spec.DaemonRequirements) bool {
	return r.Required || r.EventTime || r.CanaryAttribution || r.RemoteDelivery || r.ContinuousEvents
}
