//go:build !linux

package network

import (
	"context"
	"errors"
)

type nativeBackend struct{}

var unsupported = errors.New("network telemetry and nftables require Linux")

func (*nativeBackend) Probe(context.Context, bool) error               { return unsupported }
func (*nativeBackend) Open(context.Context) (Transport, uint16, error) { return nil, 0, unsupported }
func (*nativeBackend) Measure(context.Context, Target) (Mapping, error) {
	return Mapping{}, unsupported
}
func (*nativeBackend) Install(context.Context, Plan) error                { return unsupported }
func (*nativeBackend) Snapshot(context.Context, string) ([]byte, error)   { return nil, unsupported }
func (*nativeBackend) Remove(context.Context, Plan) error                 { return unsupported }
func (*nativeBackend) Witness(context.Context, Target, Mapping) error     { return unsupported }
func (*nativeBackend) Conntrack(context.Context, Mapping) ([]Flow, error) { return nil, unsupported }
