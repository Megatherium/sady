package source

import (
	"context"
	"errors"
)

// Unavailable explicitly represents a mechanism whose adapter is not installed
// yet. Configuration requests do not produce active or healthy coverage.
func Unavailable(name, reason string, capabilities ...Capability) Source {
	return unavailable{name: name, reason: reason, capabilities: capabilities}
}

type unavailable struct {
	name, reason string
	capabilities []Capability
}

func (u unavailable) Name() string { return u.name }
func (u unavailable) Probe(context.Context) (Probe, error) {
	return Probe{Reason: u.reason, Capabilities: u.capabilities}, nil
}
func (u unavailable) Start(context.Context, Emit) (Activation, error) {
	return Activation{}, errors.New(u.reason)
}
func (u unavailable) Health(context.Context) (Health, error) {
	return Health{Reason: u.reason}, nil
}
func (u unavailable) Stop(context.Context) error { return nil }
