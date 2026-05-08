//go:build ignore

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define AF_ALG   38
#define AF_RXRPC 33
#define EPERM    1

char LICENSE[] SEC("license") = "GPL";

SEC("lsm/socket_create")
int BPF_PROG(block_socket_family, int family, int type, int protocol, int kern, int ret)
{
	if (ret)
		return ret;

	/* kern != 0 means sock_create_kern() — the request comes from the
	 * kernel itself (e.g. fs/afs uses AF_RXRPC, IPsec stack uses
	 * AF_ALG internally). Userspace exploits go through socket(2) which
	 * sets kern == 0. Only deny that path so the mitigation does not
	 * break legitimate kernel-side users.
	 */
	if (!kern && (family == AF_ALG || family == AF_RXRPC))
		return -EPERM;

	return 0;
}
