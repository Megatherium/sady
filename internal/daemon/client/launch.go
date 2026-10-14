// Package client coordinates the prepare, launch and immutable-ID bind handshake.
package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sloth/sady/internal/daemon/config"
	"github.com/sloth/sady/internal/daemon/protocol"
	"github.com/sloth/sady/internal/daemon/service"
	"github.com/sloth/sady/internal/engine"
	"github.com/sloth/sady/internal/engine/podman"
)

type Options struct {
	Socket         string
	StoreID        string
	OnDaemonAbsent string // warn_local or refuse
	Invocation     service.Invocation
	Logger         *slog.Logger
}

type Result struct {
	ID    string
	Bound bool
}

func Start(ctx context.Context, eng engine.Engine, req engine.RunRequest, opts Options) (Result, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.OnDaemonAbsent == "" {
		opts.OnDaemonAbsent = "warn_local"
	}
	if opts.OnDaemonAbsent != "warn_local" && opts.OnDaemonAbsent != "refuse" {
		return Result{}, fmt.Errorf("invalid on-daemon-absent policy %q", opts.OnDaemonAbsent)
	}
	for _, arg := range opts.Invocation.ExtraArgs {
		if arg == "--replace" || strings.HasPrefix(arg, "--replace=") {
			return Result{}, errors.New("--replace is refused for sady run because it can replace a live bound target")
		}
	}
	strict := config.Strict(req.Spec.Daemon)
	prepRaw, err := json.Marshal(service.PrepareRequest{Spec: req.Spec, RenderedArgs: req.Args, RendererVersion: service.RendererVersion, Invocation: opts.Invocation})
	if err != nil {
		return Result{}, err
	}
	resp, err := protocol.Call(ctx, opts.Socket, protocol.Request{Method: "prepare", StoreID: opts.StoreID, Payload: prepRaw})
	if err != nil {
		if strict || opts.OnDaemonAbsent == "refuse" {
			return Result{}, fmt.Errorf("daemon prepare unavailable; launch refused: %w", err)
		}
		opts.Logger.Warn("daemon unavailable; launching local-only", "error", err)
		return runLocal(ctx, eng, req)
	}
	if resp.Error != nil {
		return Result{}, fmt.Errorf("daemon prepare %s: %s", resp.Error.Code, resp.Error.Message)
	}
	var prep service.PrepareResult
	if err := decodeData(resp, &prep); err != nil {
		return Result{}, err
	}
	strict = config.Strict(prep.EffectiveRequirements)
	if prep.Disposition == "local_only" {
		if strict {
			return Result{}, errors.New("strict daemon coverage was requested but prepare returned local-only")
		}
		opts.Logger.Warn("daemon cannot bind this launch; launching local-only", "missing", prep.Missing)
		return runLocal(ctx, eng, req)
	}
	if prep.Disposition != "prepared" || prep.StoreID == "" || prep.LaunchID == "" || prep.PolicyDigest == "" || prep.ArgsDigest == "" {
		return Result{}, errors.New("daemon returned an incomplete prepare decision")
	}
	req.Labels = service.LaunchLabels(prep)
	started := time.Now()
	id, err := eng.Run(ctx, req)
	if err != nil {
		return Result{}, err
	}
	if !podman.FullID(id) {
		return Result{}, fmt.Errorf("Podman returned a non-full container ID %q; launch may be running", id)
	}
	bindRaw, _ := json.Marshal(service.BindRequest{LaunchID: prep.LaunchID, ContainerID: id})
	bindResp, err := protocol.Call(ctx, opts.Socket, protocol.Request{Method: "bind", StoreID: prep.StoreID, Payload: bindRaw})
	if err != nil {
		return bindUncertain(eng, id, started, strict, opts.Logger, fmt.Errorf("daemon bind unavailable: %w", err))
	}
	if bindResp.Error != nil {
		return bindFailure(eng, id, started, strict, opts.Logger, fmt.Errorf("daemon bind %s: %s", bindResp.Error.Code, bindResp.Error.Message))
	}
	var target service.BoundTarget
	if err := decodeData(bindResp, &target); err != nil {
		return bindUncertain(eng, id, started, strict, opts.Logger, err)
	}
	if target.Key.ContainerID != id || target.Key.LaunchID != prep.LaunchID || target.Key.StoreID != prep.StoreID {
		return bindUncertain(eng, id, started, strict, opts.Logger, errors.New("daemon returned a different bound identity"))
	}
	opts.Logger.Info("daemon bound immutable target", "id", id, "gap", target.StartToBindGap)
	return Result{ID: id, Bound: true}, nil
}

func runLocal(ctx context.Context, eng engine.Engine, req engine.RunRequest) (Result, error) {
	id, err := eng.Run(ctx, req)
	if err != nil {
		return Result{}, err
	}
	if !podman.FullID(id) {
		return Result{}, fmt.Errorf("Podman returned a non-full container ID %q; launch may be running", id)
	}
	return Result{ID: id}, nil
}

func bindUncertain(eng engine.Engine, id string, started time.Time, strict bool, log *slog.Logger, reason error) (Result, error) {
	if !strict {
		// Binding may have committed before its reply was lost. Treat action
		// ownership as transferred until an operator resolves this gap.
		log.Warn("daemon binding uncertain; local breach action disabled because daemon may own target", "id", id, "exposure_window", time.Since(started), "error", reason)
		return Result{ID: id, Bound: true}, nil
	}
	return bindFailure(eng, id, started, strict, log, reason)
}

func bindFailure(eng engine.Engine, id string, started time.Time, strict bool, log *slog.Logger, reason error) (Result, error) {
	if !strict {
		log.Warn("daemon bind failed; continuing local-only", "id", id, "exposure_window", time.Since(started), "error", reason)
		return Result{ID: id}, nil
	}
	stopCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	stopErr := eng.Action(stopCtx, id, "stop")
	state, inspectErr := eng.Inspect(stopCtx, id)
	if inspectErr == nil && state.ID == id && state.Running {
		killErr := eng.Action(stopCtx, id, "kill")
		if killErr != nil {
			stopErr = errors.Join(stopErr, killErr)
		}
		state, inspectErr = eng.Inspect(stopCtx, id)
	}
	confirmed := errors.Is(inspectErr, engine.ErrNotFound) || (inspectErr == nil && state.ID == id && !state.Running)
	window := time.Since(started)
	if !confirmed {
		return Result{}, fmt.Errorf("strict bind failed after start (%s): %w; exact-ID stop unverified (stop=%v, inspect=%v)", window, reason, stopErr, inspectErr)
	}
	if stopErr != nil {
		return Result{}, fmt.Errorf("strict bind failed after start (%s): %w; exact-ID exit confirmed after stop error: %v", window, reason, stopErr)
	}
	return Result{}, fmt.Errorf("strict bind failed after start (%s): %w; exact-ID exit confirmed", window, reason)
}

func decodeData(resp protocol.Response, into any) error {
	raw, err := json.Marshal(resp.Data)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("decode daemon response: %w", err)
	}
	return nil
}
