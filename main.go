// SPDX-License-Identifier: Apache-2.0
//
// copy-fail-blocker loads a single BPF-LSM hook on socket_create that
// returns -EPERM whenever userspace requests an AF_ALG or AF_RXRPC
// socket. Kernel-internal sock_create_kern() callers (e.g. fs/afs) are
// allowed through. This neutralizes the attack surface for
// CVE-2026-31431 ("Copy Fail") and the RxRPC variant of "Dirty Frag",
// both of which depend on userspace access to a kernel-side in-place
// crypto path reachable via these socket families.

package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const lsmListPath = "/sys/kernel/security/lsm"

func verifyBPFLSMActive() error {
	data, err := os.ReadFile(lsmListPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", lsmListPath, err)
	}
	for _, mod := range strings.Split(strings.TrimSpace(string(data)), ",") {
		if mod == "bpf" {
			return nil
		}
	}
	return fmt.Errorf("bpf LSM is not active in %s (%q); add bpf to the kernel lsm= boot parameter", lsmListPath, strings.TrimSpace(string(data)))
}

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -cc clang -go-package main blocker bpf/blocker.c -- -I/usr/include/bpf -I/usr/include/x86_64-linux-gnu -I/usr/include/aarch64-linux-gnu -I/usr/include

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	if err := verifyBPFLSMActive(); err != nil {
		log.Fatalf("BPF-LSM preflight check failed: %v", err)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("remove memlock: %v", err)
	}

	objs := blockerObjects{}
	if err := loadBlockerObjects(&objs, nil); err != nil {
		log.Fatalf("load BPF objects: %v", err)
	}
	defer objs.Close()

	lnk, err := link.AttachLSM(link.LSMOptions{Program: objs.BlockSocketFamily})
	if err != nil {
		log.Fatalf("attach LSM hook: %v", err)
	}
	defer func() {
		if err := lnk.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			log.Printf("close link: %v", err)
		}
	}()

	log.Println("BPF-LSM hook attached on socket_create; denying userspace AF_ALG (38) and AF_RXRPC (33) with EPERM")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	log.Println("shutting down, detaching hook")
}
