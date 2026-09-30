package kernel

// The checked-in ELF requires no compiler on deployment hosts. Regenerate with
// clang 23.1.2 and the bpf2go version pinned by go.mod; TestNativeELFMatchesSource
// compares both generated artifacts without modifying the checkout.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -no-strip -target bpfel -tags linux,amd64 -type event native events.bpf.c -- -O2 -g -Wall -Werror
