/*
 * CVE-2026-143204 — OnePlus 16 (PYB110, 6.18.21) UMH finishing helper.
 *
 * Launched by uar_61821.c Stage C through the forged
 * call_usermodehelper_exec_work() on the controlled page P.  The helper
 * runs as uid 0 with full capabilities, no app seccomp and SELinux
 * permissive, so the KernelSU finishing step is a direct manager
 * `libksud.so late-load` invocation.  The default manager is FinaSU:
 *
 *   libksud.so late-load --allow-shell --kmi android17-6.18-kg5 \
 *       --package-name me.yuki.fina
 *
 * KSU_PACKAGE can select another installed manager, for example the
 * official KernelSU package (me.weishu.kernelsu).  The official package
 * has no FinaSU kg suffix, so KMI auto-detection is left to ksud.
 *
 * Unlike the older vivo 6.12.58 chain (src/lateload.inc), no live
 * kallsyms file is generated and there is no private mount namespace /
 * bind mount of /proc/kallsyms or /proc/sys/kernel/kptr_restrict: those
 * were vivo-specific workarounds for a shell-credential chain.  Here the
 * UMH process already holds full root capabilities and the permissive
 * window covers ksud's kallsyms read and module load.
 *
 * argv[1] (optional) is the marker/log path written by the helper; the
 * late-load child log is created next to it as ksu_late_load.log.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define DEFAULT_MARKER "/data/local/tmp/ksu_load_marker.txt"
#define DEFAULT_PACKAGE "me.yuki.fina"
#define DF_PREFS_PATH "/data/user_de/0/df.root.uar/shared_prefs/dfroot.xml"
#define VECTOR_MODULE_DIR "/data/adb/modules/zygisk_vector"
#define VECTOR_DISABLE VECTOR_MODULE_DIR "/disable"
#ifndef KSUD_APP_ROOT
#define KSUD_APP_ROOT "/data/app"
#endif
#ifndef KSUD_ADB_DIR
#define KSUD_ADB_DIR "/data/adb"
#endif
#define UNLOAD_GUARD_MODULE "oplus_secure_guard_new"
#ifndef SYS_delete_module
#define SYS_delete_module 106
#endif
#ifndef SYS_reboot
#if defined(__aarch64__)
#define SYS_reboot 142
#else
#define SYS_reboot __NR_reboot
#endif
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif

struct root_keeper_report {
	long long copied;
	long long errors;
	long long sources;
	long long scan_errors;
};

static void root_keeper_ignore_signals(void)
{
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGINT, SIG_IGN);
	(void)signal(SIGQUIT, SIG_IGN);
	(void)signal(SIGTERM, SIG_IGN);
	(void)signal(SIGALRM, SIG_IGN);
	(void)signal(SIGUSR1, SIG_IGN);
	(void)signal(SIGUSR2, SIG_IGN);
	(void)signal(SIGPIPE, SIG_IGN);
	(void)signal(SIGXCPU, SIG_IGN);
	(void)signal(SIGXFSZ, SIG_IGN);
}

/*
 * Fork a root-owned (kernel-domain, uid 0) holder before SELinux is restored.
 * The app-uid UAR keepers die on app force-stop, closing the last reference
 * to sockets with dangling OOO/queue pointers and panicking.  This holder
 * duplicates every descriptor held by the kfd-hold* keeper processes while
 * the permissive window is still open, then parks until reboot.  It is only
 * a safety holder: no filesystem persistence, no autostart, killed on reboot.
 */
static void root_keeper_child(int report_fd)
{
	struct root_keeper_report rep;
	struct rlimit lim;
	DIR *proc;
	struct dirent *de;
	int oomfd;

	memset(&rep, 0, sizeof(rep));
	if (getrlimit(RLIMIT_NOFILE, &lim) == 0) {
		struct rlimit high = { 1048576, 1048576 };

		lim.rlim_cur = lim.rlim_max;
		if (setrlimit(RLIMIT_NOFILE, &high) != 0)
			(void)setrlimit(RLIMIT_NOFILE, &lim);
	}
	(void)setsid();
	(void)prctl(PR_SET_PDEATHSIG, 0);
	(void)prctl(PR_SET_NAME, "hb-root-hold", 0, 0, 0);
	root_keeper_ignore_signals();
	oomfd = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
	if (oomfd >= 0) {
		(void)write(oomfd, "-1000\n", 6);
		close(oomfd);
	}
	proc = opendir("/proc");
	if (proc == NULL) {
		rep.scan_errors++;
	} else {
		while ((de = readdir(proc)) != NULL) {
			char *end = NULL;
			long pid = strtol(de->d_name, &end, 10);
			char comm_path[64];
			char comm[64];
			int comm_fd;
			ssize_t comm_n;
			int pidfd;
			char fd_dir_path[96];
			DIR *fd_dir;
			struct dirent *fe;

			if (de->d_name[0] == 0 || end == NULL || *end != 0 ||
			    pid <= 0)
				continue;
			snprintf(comm_path, sizeof(comm_path),
				 "/proc/%ld/comm", pid);
			comm_fd = open(comm_path, O_RDONLY | O_CLOEXEC);
			if (comm_fd < 0)
				continue;
			comm_n = read(comm_fd, comm, sizeof(comm) - 1);
			close(comm_fd);
			if (comm_n <= 0)
				continue;
			comm[comm_n] = 0;
			while (comm_n > 0 &&
			       (comm[comm_n - 1] == '\n' ||
				comm[comm_n - 1] == '\r'))
				comm[--comm_n] = 0;
			if (strncmp(comm, "kfd-hold", 8) != 0)
				continue;
			pidfd = (int)syscall(__NR_pidfd_open, (pid_t)pid, 0);
			if (pidfd < 0) {
				rep.scan_errors++;
				continue;
			}
			rep.sources++;
			snprintf(fd_dir_path, sizeof(fd_dir_path),
				 "/proc/%ld/fd", pid);
			fd_dir = opendir(fd_dir_path);
			if (fd_dir == NULL) {
				rep.scan_errors++;
				close(pidfd);
				continue;
			}
			while ((fe = readdir(fd_dir)) != NULL) {
				char *fend = NULL;
				long fdnum = strtol(fe->d_name, &fend, 10);
				int dupfd;

				if (fe->d_name[0] == 0 || fend == NULL ||
				    *fend != 0 || fdnum < 3)
					continue;
				dupfd = (int)syscall(__NR_pidfd_getfd, pidfd,
						     (unsigned int)fdnum, 0);
				if (dupfd >= 0)
					rep.copied++;
				else
					rep.errors++;
			}
			closedir(fd_dir);
			close(pidfd);
		}
		closedir(proc);
	}
	(void)write(report_fd, &rep, sizeof(rep));
	close(report_fd);
	for (;;)
		(void)pause();
}

static int valid_manager_package(const char *s)
{
	size_t i;

	if (s == NULL || s[0] == '\0' || strlen(s) > 64)
		return 0;
	for (i = 0; s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];

		if (!((c >= 'a' && c <= 'z') ||
		      (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') ||
		      c == '.' || c == '_' || c == '-'))
			return 0;
	}
	return 1;
}

static int logfd = -1;
#define MARKER_MAP_SIZE 16384U
static unsigned char *marker_map;
static size_t marker_map_used;
static int g_ksu_probe_observed;
static char g_late_log[512] = "/data/local/tmp/ksu_late_load.log";

static void logline(const char *fmt, ...)
{
	char buf[2048];
	va_list ap;
	int n;

	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if (n > (int)sizeof(buf) - 1)
		n = (int)sizeof(buf) - 1;
	if (marker_map != NULL) {
		/* Marker file is pre-sized and mapped MAP_SHARED while SELinux
		 * is permissive.  Appends after kernelsu.ko switches to
		 * Enforcing are pure memory stores; the original marker thus
		 * keeps the module-state result instead of stopping at
		 * LATE_LOAD_BEGIN. */
		if (marker_map_used + (size_t)n < MARKER_MAP_SIZE) {
			memcpy(marker_map + marker_map_used, buf, (size_t)n);
			marker_map_used += (size_t)n;
		}
	} else if (logfd >= 0) {
		(void)write(logfd, buf, (size_t)n);
		(void)fsync(logfd);
	}
}

static void shrink_marker_file(void)
{
	if (logfd >= 0 && marker_map != NULL && marker_map_used > 0)
		(void)ftruncate(logfd, (off_t)marker_map_used);
}

static int read_file(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, cap - 1);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = 0;
	return (int)n;
}

/* DFRoot: Vector's daemon issues `ctl.restart zygote` when it is started by
 * ksud late-load, independent of DFRoot's soft_reboot pref. When soft_reboot
 * is off, hide only zygisk_vector from this late-load via the KernelSU
 * `disable` marker, then remove the marker while the permissive window is
 * reopened below so the module loads normally on the next boot. */
static int df_soft_reboot_enabled(void)
{
	char buf[4096];
	int n = read_file(DF_PREFS_PATH, buf, sizeof(buf));
	char *p, *tag_end, *v;

	if (n <= 0)
		return 0;
	buf[n] = 0;
	p = strstr(buf, "name=\"soft_reboot\"");
	if (p == NULL)
		return 0;
	tag_end = strchr(p, '>');
	v = strstr(p, "value=\"true\"");
	return v != NULL && tag_end != NULL && v < tag_end;
}

static int df_fix_vector_reboot_enabled(void)
{
	char buf[4096];
	int n = read_file(DF_PREFS_PATH, buf, sizeof(buf));
	char *p, *tag_end, *v;

	if (n <= 0)
		return 1;
	buf[n] = 0;
	p = strstr(buf, "name=\"fix_vector_reboot\"");
	if (p == NULL)
		return 1;
	tag_end = strchr(p, '>');
	v = strstr(p, "value=\"false\"");
	return !(v != NULL && tag_end != NULL && v < tag_end);
}

static int vector_guard_arm(void)
{
	struct stat st;
	int fd;

	if (stat(VECTOR_MODULE_DIR, &st) != 0 || !S_ISDIR(st.st_mode))
		return 0;
	if (access(VECTOR_DISABLE, F_OK) == 0) {
		logline("VECTOR_GUARD=already-disabled\n");
		return 0;
	}
	fd = open(VECTOR_DISABLE, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
		  0644);
	if (fd < 0) {
		logline("VECTOR_GUARD_ARM_FAIL errno=%d\n", errno);
		return 0;
	}
	close(fd);
	logline("VECTOR_GUARD=armed\n");
	return 1;
}

static void vector_guard_restore(int armed)
{
	if (!armed)
		return;
	if (unlink(VECTOR_DISABLE) == 0)
		logline("VECTOR_GUARD=restored\n");
	else
		logline("VECTOR_GUARD_RESTORE_FAIL errno=%d\n", errno);
}

static void read_val(const char *tag, const char *path)
{
	char b[4096];
	int n = read_file(path, b, sizeof(b));

	if (n < 0) {
		logline("%s=ERR%d\n", tag, errno);
		return;
	}
	while (n > 0 && (b[n - 1] == '\n' || b[n - 1] == '\r'))
		b[--n] = 0;
	if (n > 1000)
		b[1000] = 0;
	logline("%s=%s\n", tag, b);
}

static int write_enforce(const char *value)
{
	int fd = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);
	int err = 0;
	size_t len = strlen(value);

	if (fd < 0)
		return errno;
	if (write(fd, value, len) != (ssize_t)len)
		err = errno ? errno : EIO;
	close(fd);
	return err;
}

static int module_live(char *line, size_t cap, int *readable)
{
	FILE *f = fopen("/proc/modules", "r");
	char l[512];
	int live = 0;

	if (readable != NULL)
		*readable = 0;
	if (line != NULL && cap > 0)
		line[0] = 0;
	if (f == NULL)
		return 0;
	if (readable != NULL)
		*readable = 1;
	while (fgets(l, sizeof(l), f) != NULL) {
		if (!strncmp(l, "kernelsu ", 9)) {
			if (line != NULL && cap > 0) {
				snprintf(line, cap, "%s", l);
				while (strlen(line) &&
				       (line[strlen(line) - 1] == '\n' ||
					line[strlen(line) - 1] == '\r'))
					line[strlen(line) - 1] = 0;
			}
			if (strstr(l, " Live"))
				live = 1;
			break;
		}
	}
	fclose(f);
	return live;
}

/* KernelSU drives its fd handshake through reboot(0xdeadbeef,
 * 0xcafebabe, 0, &fd).  When kernelsu.ko is live this returns a control
 * fd even under Enforcing where u:r:kernel:s0 has no proc_modules read
 * permission; when it is absent the normal reboot syscall returns -EINVAL
 * for the unknown magic without side effects. */
static int ksu_reboot_probe(void)
{
	int fd = -1;

	errno = 0;
	(void)syscall(SYS_reboot, 0xdeadbeefU, 0xcafebabeU, 0U, &fd);
	if (fd >= 0) {
		(void)close(fd);
		return 1;
	}
	return 0;
}

static int probe_module_state(char *line, size_t cap, const char **source,
			      int *proc_readable_out, int *probe_out)
{
	int proc_readable = 0;
	int proc_live = module_live(line, cap, &proc_readable);
	int probe = 0;
	int live = proc_live;
	const char *src = "none";

	if (proc_live) {
		src = "proc_modules";
	} else if (proc_readable) {
		/* /proc/modules is readable and says kernelsu is not live.
		 * Do not churn the KernelSU control-fd handshake every 100ms
		 * during late-load polling; only use the reboot-magic probe
		 * when proc_modules is denied (Enforcing). */
		src = (line != NULL && line[0] != 0) ? "ksu_coming" : "none";
	} else {
		probe = ksu_reboot_probe();
		if (probe) {
			g_ksu_probe_observed = 1;
			live = 1;
			src = "ksu_reboot_probe";
			if (line != NULL && cap > 0)
				snprintf(line, cap,
					 "kernelsu (ksu_reboot_probe)");
		} else {
			src = "denied";
		}
	}
	if (source != NULL)
		*source = src;
	if (proc_readable_out != NULL)
		*proc_readable_out = proc_readable;
	if (probe_out != NULL)
		*probe_out = probe;
	return live;
}

static int str_contains_ci(const char *haystack, const char *needle);

/*
 * Locate the manager's ksud binary.  Most managers ship it as libksud.so,
 * but SukiSU Ultra / SukiSU Nova rename it to an obfuscated native library
 * (e.g. libsowoixhevi.so, libcixtunfhav.so) and may leave it inside the
 * APK/split APK instead of the extracted lib/arm64 directory.  The binary
 * is identified by running "<candidate> -V" and requiring a clean exit
 * whose stdout contains "ksud" (same criterion as the app's KsudProbe).
 */
static int ksud_exec_probe(const char *path, char *ver, size_t vercap)
{
	int pipefd[2] = { -1, -1 };
	pid_t pid;
	int st = 0, done = 0;
	char out[512];
	size_t out_len = 0;

	if (pipe(pipefd) != 0)
		return 0;
	if (pipefd[0] <= 2 || pipefd[1] <= 2) {
		int hi0 = fcntl(pipefd[0], F_DUPFD_CLOEXEC, 3);
		int hi1 = fcntl(pipefd[1], F_DUPFD_CLOEXEC, 3);

		if (hi0 >= 0 && hi1 >= 0) {
			close(pipefd[0]);
			close(pipefd[1]);
			pipefd[0] = hi0;
			pipefd[1] = hi1;
		} else {
			if (hi0 >= 0)
				close(hi0);
			if (hi1 >= 0)
				close(hi1);
		}
	}
	pid = fork();
	if (pid == 0) {
		int nullfd = open("/dev/null", O_WRONLY | O_CLOEXEC);
		char *argv[3];

		setenv("PATH",
		       "/system/bin:/system/xbin:/vendor/bin:/sbin:/data/adb/ksu/bin",
		       1);
		setenv("HOME", "/", 1);
		setenv("ANDROID_ROOT", "/system", 1);
		setenv("ANDROID_DATA", "/data", 1);
		if (pipefd[0] != 0 && pipefd[0] != 1 && pipefd[0] != 2)
			close(pipefd[0]);
		if (pipefd[1] > 2) {
			dup2(pipefd[1], 1);
			close(pipefd[1]);
		}
		if (nullfd >= 0) {
			dup2(nullfd, 2);
			if (nullfd > 2)
				close(nullfd);
		}
		argv[0] = (char *)path;
		argv[1] = (char *)"-V";
		argv[2] = NULL;
		execv(path, argv);
		_exit(127);
	}
	close(pipefd[1]);
	if (pid < 0) {
		close(pipefd[0]);
		return 0;
	}
	(void)fcntl(pipefd[0], F_SETFL,
		    fcntl(pipefd[0], F_GETFL, 0) | O_NONBLOCK);
	for (int elapsed = 0; elapsed < 2000; elapsed += 5) {
		pid_t w;
		char buf[256];
		ssize_t n;

		do {
			w = waitpid(pid, &st, WNOHANG);
		} while (w < 0 && errno == EINTR);
		while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
			if (out_len + (size_t)n < sizeof(out) - 1) {
				memcpy(out + out_len, buf, (size_t)n);
				out_len += (size_t)n;
			}
		}
		if (w == pid) {
			done = 1;
			break;
		}
		if (w < 0)
			break;
		usleep(5000);
	}
	if (!done) {
		kill(pid, SIGKILL);
		for (int r = 0; r < 50; r++) {
			pid_t w = waitpid(pid, &st, WNOHANG);

			if (w == pid || w < 0)
				break;
			usleep(5000);
		}
	}
	{
		char buf[256];
		ssize_t n;

		while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
			if (out_len + (size_t)n < sizeof(out) - 1) {
				memcpy(out + out_len, buf, (size_t)n);
				out_len += (size_t)n;
			}
		}
	}
	close(pipefd[0]);
	out[out_len] = 0;
	if (!done || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
		return 0;
	if (!str_contains_ci(out, "ksud"))
		return 0;
	if (ver != NULL && vercap != 0) {
		size_t n = strcspn(out, "\r\n");

		if (n >= vercap)
			n = vercap - 1;
		memcpy(ver, out, n);
		ver[n] = 0;
	}
	return 1;
}

static int file_is_elf(const char *path)
{
	unsigned char h[4];
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	int ok = 0;

	if (fd >= 0) {
		if (read(fd, h, sizeof(h)) == (ssize_t)sizeof(h) &&
		    h[0] == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F')
			ok = 1;
		close(fd);
	}
	return ok;
}

static int copy_file_exec(const char *src, const char *dst)
{
	int in = open(src, O_RDONLY | O_CLOEXEC);
	int out;
	char buf[65536];
	ssize_t r;

	if (in < 0)
		return -1;
	out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
	if (out < 0) {
		close(in);
		return -1;
	}
	while ((r = read(in, buf, sizeof(buf))) > 0) {
		ssize_t off = 0;

		while (off < r) {
			ssize_t w = write(out, buf + off, (size_t)(r - off));

			if (w <= 0) {
				close(in);
				close(out);
				return -1;
			}
			off += w;
		}
	}
	close(in);
	if (r < 0 || fsync(out) != 0) {
		close(out);
		return -1;
	}
	close(out);
	(void)chmod(dst, 0755);
	return 0;
}

static void ksud_adb_path(char *out, size_t cap, const char *package)
{
	mkdir(KSUD_ADB_DIR, 0755);
	snprintf(out, cap, KSUD_ADB_DIR "/ksud-%s", package);
}

static int try_ksud_candidate(const char *path, const char *package,
			      char *out, size_t cap, int *probed)
{
	char ver[160];
	char adb[320];

	if (!file_is_elf(path))
		return 0;
	(*probed)++;
	if (access(path, X_OK) == 0) {
		if (ksud_exec_probe(path, ver, sizeof(ver))) {
			snprintf(out, cap, "%s", path);
			return 1;
		}
		return 0;
	}
	ksud_adb_path(adb, sizeof(adb), package);
	if (copy_file_exec(path, adb) != 0)
		return 0;
	if (ksud_exec_probe(adb, ver, sizeof(ver))) {
		snprintf(out, cap, "%s", adb);
		return 1;
	}
	unlink(adb);
	return 0;
}

static int try_ksud_temp(const char *tmp, const char *package,
			 char *out, size_t cap)
{
	char ver[160];
	char adb[320];

	if (!file_is_elf(tmp) || !ksud_exec_probe(tmp, ver, sizeof(ver))) {
		unlink(tmp);
		return 0;
	}
	ksud_adb_path(adb, sizeof(adb), package);
	if (rename(tmp, adb) != 0) {
		if (copy_file_exec(tmp, adb) != 0) {
			unlink(tmp);
			return 0;
		}
		unlink(tmp);
	}
	(void)chmod(adb, 0755);
	snprintf(out, cap, "%s", adb);
	return 1;
}

static int scan_ksud_libdir(const char *dir, const char *package,
			    char *out, size_t cap, int *files, int *probed)
{
	DIR *d = opendir(dir);
	struct dirent *de;
	int found = 0;

	if (d == NULL)
		return 0;
	while (!found && (de = readdir(d)) != NULL) {
		char path[PATH_MAX];

		if (strcmp(de->d_name, "libksud.so") != 0)
			continue;
		snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
		(*files)++;
		if (try_ksud_candidate(path, package, out, cap, probed))
			found = 1;
	}
	rewinddir(d);
	while (!found && (de = readdir(d)) != NULL) {
		char path[PATH_MAX];
		struct stat st;

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..") ||
		    !strcmp(de->d_name, "libksud.so"))
			continue;
		if (*files >= 128)
			break;
		snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
		if (stat(path, &st) != 0 || !S_ISREG(st.st_mode) ||
		    st.st_size == 0)
			continue;
		(*files)++;
		if (try_ksud_candidate(path, package, out, cap, probed))
			found = 1;
	}
	closedir(d);
	return found;
}

static int find_ksud_libdirs(const char *package, char *out, size_t cap,
			     int *files, int *probed, int *dirs_seen)
{
	static const char *const patterns[] = {
		KSUD_APP_ROOT "/*/%s-*/lib/arm64",
		KSUD_APP_ROOT "/%s-*/lib/arm64",
	};
	char pattern[512];

	for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
		glob_t g;
		int rc;

		snprintf(pattern, sizeof(pattern), patterns[i], package);
		memset(&g, 0, sizeof(g));
		rc = glob(pattern, 0, NULL, &g);
		if (rc != 0) {
			globfree(&g);
			continue;
		}
		for (size_t j = 0; j < g.gl_pathc; j++) {
			if (*dirs_seen >= 16)
				break;
			(*dirs_seen)++;
			if (scan_ksud_libdir(g.gl_pathv[j], package, out, cap,
					     files, probed)) {
				globfree(&g);
				return 1;
			}
		}
		globfree(&g);
	}
	return 0;
}

static unsigned long zip_le16(const unsigned char *p)
{
	return (unsigned long)p[0] | ((unsigned long)p[1] << 8);
}

static unsigned long zip_le32(const unsigned char *p)
{
	return (unsigned long)p[0] | ((unsigned long)p[1] << 8) |
	       ((unsigned long)p[2] << 16) | ((unsigned long)p[3] << 24);
}

static int extract_zip_entry(int fd, unsigned long off, unsigned long size,
			     const char *dst)
{
	int out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
	unsigned char buf[65536];
	unsigned long done = 0;
	int ok = 1;

	if (out < 0)
		return 0;
	while (done < size) {
		size_t want = size - done > sizeof(buf) ?
			      sizeof(buf) : (size_t)(size - done);
		ssize_t n = pread(fd, buf, want, (off_t)(off + done));
		ssize_t w;

		if (n <= 0) {
			ok = 0;
			break;
		}
		w = write(out, buf, (size_t)n);
		if (w != n) {
			ok = 0;
			break;
		}
		done += (unsigned long)n;
	}
	if (ok && fsync(out) != 0)
		ok = 0;
	close(out);
	if (!ok) {
		unlink(dst);
		return 0;
	}
	(void)chmod(dst, 0755);
	return 1;
}

static int extract_apk_ksud(const char *apk, const char *package,
			    char *out, size_t cap, int *zip_libs, int *probed)
{
	int fd;

	mkdir(KSUD_ADB_DIR, 0755);
	fd = open(apk, O_RDONLY | O_CLOEXEC);
	struct stat st;
	off_t fsize;
	unsigned char *tail = NULL, *cd = NULL;
	size_t tail_len, i;
	unsigned long cd_off = 0, cd_size = 0;
	int found = 0;

	if (fd < 0)
		return 0;
	if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
	    st.st_size < 22) {
		close(fd);
		return 0;
	}
	fsize = st.st_size;
	tail_len = fsize < 65557 ? (size_t)fsize : 65557;
	tail = malloc(tail_len);
	if (tail == NULL) {
		close(fd);
		return 0;
	}
	if (pread(fd, tail, tail_len, fsize - (off_t)tail_len) !=
	    (ssize_t)tail_len)
		goto out;
	for (i = tail_len - 22;; i--) {
		if (tail[i] == 'P' && tail[i + 1] == 'K' &&
		    tail[i + 2] == 5 && tail[i + 3] == 6) {
			cd_size = zip_le32(tail + i + 12);
			cd_off = zip_le32(tail + i + 16);
			break;
		}
		if (i == 0)
			goto out;
	}
	if (cd_size == 0 || cd_size > (64UL << 20) ||
	    cd_off > (unsigned long)fsize ||
	    cd_size > (unsigned long)fsize - cd_off)
		goto out;
	cd = malloc(cd_size);
	if (cd == NULL)
		goto out;
	if (pread(fd, cd, cd_size, (off_t)cd_off) != (ssize_t)cd_size)
		goto out;
	{
		size_t pos = 0;

		while (pos + 46 <= cd_size && !found) {
			unsigned long sig, method, csize, loff;
			size_t nlen, elen, clen;
			const unsigned char *name;

			sig = zip_le32(cd + pos);
			if (sig != 0x02014b50)
				break;
			method = zip_le16(cd + pos + 10);
			csize = zip_le32(cd + pos + 20);
			nlen = (size_t)zip_le16(cd + pos + 28);
			elen = (size_t)zip_le16(cd + pos + 30);
			clen = (size_t)zip_le16(cd + pos + 32);
			loff = zip_le32(cd + pos + 42);
			if (pos + 46 + nlen + elen + clen > cd_size)
				break;
			name = cd + pos + 46;
			if (nlen > 14 &&
			    memcmp(name, "lib/arm64-v8a/", 14) == 0 &&
			    name[nlen - 1] != '/') {
				(*zip_libs)++;
				if (method == 0 && csize > 0 &&
				    csize <= (64UL << 20) &&
				    loff + 30 <= (unsigned long)fsize) {
					unsigned char lh[30];
					unsigned char magic[4];
					unsigned long lnlen, lelen, data_off;
					char tmp[320];

					if (pread(fd, lh, 30,
						  (off_t)loff) == 30 &&
					    zip_le32(lh) == 0x04034b50) {
						lnlen = zip_le16(lh + 26);
						lelen = zip_le16(lh + 28);
						data_off = loff + 30 + lnlen +
							   lelen;
						if (data_off <=
							    (unsigned long)fsize &&
						    csize <= (unsigned long)fsize -
							     data_off &&
						    pread(fd, magic, 4,
							  (off_t)data_off) == 4 &&
						    magic[0] == 0x7f &&
						    magic[1] == 'E' &&
						    magic[2] == 'L' &&
						    magic[3] == 'F') {
							snprintf(tmp,
								 sizeof(tmp),
								 KSUD_ADB_DIR
								 "/.ksud-cand-%s",
								 package);
							if (extract_zip_entry(
								    fd, data_off,
								    csize, tmp)) {
								(*probed)++;
								if (try_ksud_temp(
									    tmp,
									    package,
									    out, cap))
									found = 1;
							}
						}
					}
				}
			}
			pos += 46 + nlen + elen + clen;
		}
	}
out:
	free(cd);
	free(tail);
	close(fd);
	return found;
}

static int find_ksud_apks(const char *package, char *out, size_t cap,
			  int *apks, int *zip_libs, int *probed)
{
	static const char *const patterns[] = {
		KSUD_APP_ROOT "/*/%s-*/*.apk",
		KSUD_APP_ROOT "/%s-*/*.apk",
	};
	char pattern[512];

	for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
		glob_t g;
		int rc;

		snprintf(pattern, sizeof(pattern), patterns[i], package);
		memset(&g, 0, sizeof(g));
		rc = glob(pattern, 0, NULL, &g);
		if (rc != 0) {
			globfree(&g);
			continue;
		}
		for (size_t j = 0; j < g.gl_pathc; j++) {
			if (*apks >= 16)
				break;
			(*apks)++;
			if (extract_apk_ksud(g.gl_pathv[j], package, out,
					     cap, zip_libs, probed)) {
				globfree(&g);
				return 1;
			}
		}
		globfree(&g);
	}
	return 0;
}

static int find_ksud(char *out, size_t cap, const char *package)
{
	glob_t g;
	char pattern[512];
	int files = 0, probed = 0, dirs = 0, apks = 0, zip_libs = 0;

	/* Fast path: conventional libksud.so in an extracted lib/arm64 dir. */
	memset(&g, 0, sizeof(g));
	snprintf(pattern, sizeof(pattern),
		 KSUD_APP_ROOT "/*/%s-*/lib/arm64/libksud.so", package);
	if (glob(pattern, 0, NULL, &g) == 0) {
		for (size_t i = 0; i < g.gl_pathc; i++) {
			struct stat st;

			if (stat(g.gl_pathv[i], &st) == 0 &&
			    st.st_size > 1024 * 1024) {
				files++;
				if (try_ksud_candidate(g.gl_pathv[i], package, out,
						       cap, &probed)) {
					globfree(&g);
					return 0;
				}
			}
		}
	}
	globfree(&g);
	if (find_ksud_libdirs(package, out, cap, &files, &probed, &dirs))
		return 0;
	if (find_ksud_apks(package, out, cap, &apks, &zip_libs, &probed))
		return 0;
	if (strcmp(package, DEFAULT_PACKAGE) == 0 &&
	    access("/data/adb/ksud", X_OK) == 0) {
		logline("KSUD_PATH_FALLBACK=/data/adb/ksud\n");
		snprintf(out, cap, "/data/adb/ksud");
		return 0;
	}
	logline("KSUD_SCAN libdirs=%d files=%d probed=%d apks=%d zip_libs=%d\n",
		dirs, files, probed, apks, zip_libs);
	if (strcmp(package, DEFAULT_PACKAGE) != 0)
		logline("KSUD_FALLBACK_SKIPPED nondefault=%s\n", package);
	return -1;
}

/*
 * FinaSU v2.0.4+ splits the android17-6.18 module by KMI generation:
 * android17-6.18-kg5_kernelsu.ko / android17-6.18-kg6_kernelsu.ko.
 * For a release like 6.18.21-android17-5-g... the generation is the
 * "-android17-5-" component, and ksud expects android17-6.18-kg5.
 */
static int derive_kmi(const char *rel, char *out, size_t cap)
{
	int maj = 0, min = 0, android = 0, gen = -1;
	const char *p = strstr(rel, "-android");
	int kg;

	if (sscanf(rel, "%d.%d", &maj, &min) != 2 || p == NULL)
		return -1;
	if (sscanf(p, "-android%d-%d-", &android, &gen) != 2) {
		if (sscanf(p, "-android%d-", &android) != 1)
			return -1;
		gen = -1;
	}
	if (android == 17 && maj == 6 && min == 18) {
		/* FinaSU generation split list for android17-6.18: {5, 6}: pick
		 * the largest generation <= current, latest when unknown. */
		if (gen < 0)
			kg = 6;
		else if (gen >= 6)
			kg = 6;
		else if (gen >= 5)
			kg = 5;
		else
			kg = 5;
	} else {
		kg = (gen < 0 || gen < 5) ? 5 : (gen > 6 ? 6 : gen);
	}
	snprintf(out, cap, "android%d-%d.%d-kg%d", android, maj, min, kg);
	return 0;
}

static int run_cmd_log(const char *tag, const char *path, char *const argv[],
		       int timeout_ms)
{
	int pipefd[2] = { -1, -1 };
	pid_t pid;
	int st = 0, done = 0;
	char out[2048];
	size_t out_len = 0;

	if (pipe(pipefd) != 0)
		return -1;
	/* Keep the pipe write end clear of fd 0..2 so dup2/close cannot
	 * close stdout/stderr in the child. */
	if (pipefd[0] <= 2 || pipefd[1] <= 2) {
		int hi0 = fcntl(pipefd[0], F_DUPFD_CLOEXEC, 3);
		int hi1 = fcntl(pipefd[1], F_DUPFD_CLOEXEC, 3);

		if (hi0 >= 0 && hi1 >= 0) {
			close(pipefd[0]);
			close(pipefd[1]);
			pipefd[0] = hi0;
			pipefd[1] = hi1;
		} else {
			if (hi0 >= 0)
				close(hi0);
			if (hi1 >= 0)
				close(hi1);
		}
	}
	pid = fork();
	if (pid == 0) {
		setenv("PATH",
		       "/system/bin:/system/xbin:/vendor/bin:/sbin:/data/adb/ksu/bin",
		       1);
		setenv("HOME", "/", 1);
		setenv("ANDROID_ROOT", "/system", 1);
		setenv("ANDROID_DATA", "/data", 1);
		if (pipefd[0] != 0 && pipefd[0] != 1 && pipefd[0] != 2)
			close(pipefd[0]);
		if (pipefd[1] > 2) {
			dup2(pipefd[1], 1);
			dup2(pipefd[1], 2);
			close(pipefd[1]);
		}
		execv(path, argv);
		_exit(127);
	}
	close(pipefd[1]);
	if (pid < 0) {
		close(pipefd[0]);
		return -1;
	}
	(void)fcntl(pipefd[0], F_SETFL,
		    fcntl(pipefd[0], F_GETFL, 0) | O_NONBLOCK);
	{
		int reaped = 0;
		int wait_error = 0;

		for (int elapsed = 0; elapsed < timeout_ms; elapsed += 5) {
			pid_t w;
			char buf[512];
			ssize_t n;

			do {
				w = waitpid(pid, &st, WNOHANG);
			} while (w < 0 && errno == EINTR);
			while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
				if (out_len + (size_t)n < sizeof(out) - 1) {
					memcpy(out + out_len, buf, (size_t)n);
					out_len += (size_t)n;
				}
			}
			if (w == pid) {
				done = 1;
				reaped = 1;
				break;
			}
			if (w < 0) {
				wait_error = errno;
				break;
			}
			usleep(5000);
		}
		if (!done && !reaped) {
			int kill_rc;
			int kill_errno;
			pid_t rw;

			/* A timed-out command must not keep running.  Reap
			 * with bounded WNOHANG polling: SIGKILL cannot finish
			 * a child stuck in uninterruptible D state, so a
			 * blocking waitpid(pid, &st, 0) here could hang the
			 * helper until the outer 120s timeout. */
			errno = 0;
			kill_rc = kill(pid, SIGKILL);
			kill_errno = kill_rc == 0 ? 0 : errno;
			reaped = 0;
			for (int r = 0; r < 100; r++) {
				rw = waitpid(pid, &st, WNOHANG);
				if (rw == pid) {
					reaped = 1;
					break;
				}
				if (rw < 0) {
					if (errno == EINTR)
						continue;
					break;
				}
				usleep(10000);
			}
			logline("%s_TIMEOUT pid=%d wait_errno=%d kill_rc=%d kill_errno=%d reaped=%d\n",
				tag, (int)pid, wait_error, kill_rc,
				kill_errno, reaped);
		}
	}
	{
		char buf[512];
		ssize_t n;

		while ((n = read(pipefd[0], buf, sizeof(buf))) > 0) {
			if (out_len + (size_t)n < sizeof(out) - 1) {
				memcpy(out + out_len, buf, (size_t)n);
				out_len += (size_t)n;
			}
		}
		if (out_len > 0) {
			out[out_len] = 0;
			while (out_len > 0 &&
			       (out[out_len - 1] == '\n' ||
				out[out_len - 1] == '\r'))
				out[--out_len] = 0;
			if (out_len > 0)
				logline("%s_OUT=%s\n", tag, out);
		}
	}
	close(pipefd[0]);
	logline("%s_DONE=%d RC=%d\n", tag, done,
		done && WIFEXITED(st) ? WEXITSTATUS(st) : -1);
	return done ? (WIFEXITED(st) ? WEXITSTATUS(st) : -1) : -2;
}

static int install_ksud_if_needed(const char *ksud)
{
	FILE *in, *out;
	char b[65536];
	size_t r;

	mkdir("/data/adb", 0755);
	mkdir("/data/adb/ksu", 0755);
	mkdir("/data/adb/ksu/bin", 0755);
	if (access("/data/adb/ksud", X_OK) == 0) {
		logline("KSUD_PRESENT /data/adb/ksud\n");
		return 0;
	}
	in = fopen(ksud, "rb");
	out = in ? fopen("/data/adb/ksud", "wb") : NULL;
	if (in && out) {
		int write_failed = 0;

		while ((r = fread(b, 1, sizeof(b), in)) > 0) {
			if (fwrite(b, 1, r, out) != r) {
				write_failed = 1;
				break;
			}
		}
		if (fflush(out) != 0 || fsync(fileno(out)) != 0)
			write_failed = 1;
		if (fclose(out) != 0)
			write_failed = 1;
		fclose(in);
		if (write_failed) {
			logline("KSUD_INSTALL_WRITE_FAIL errno=%d\n", errno);
			return -1;
		}
		chmod("/data/adb/ksud", 0755);
		logline("KSUD_INSTALLED from %s\n", ksud);
		return 0;
	}
	if (out)
		fclose(out);
	if (in)
		fclose(in);
	logline("KSUD_INSTALL_FAIL errno=%d\n", errno);
	return -1;
}

/* Return the value of a build property from common prop files, falling
 * back to /system/bin/getprop (the UMH environment has /system/bin PATH). */
static int read_prop_value(const char *key, char *out, size_t cap)
{
	static const char *const paths[] = {
		"/my_product/build.prop",
		"/system/build.prop",
		"/vendor/build.prop",
		"/product/build.prop",
		"/odm/etc/build.prop",
	};
	size_t klen = strlen(key);
	unsigned int i;

	out[0] = 0;
	for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		FILE *f = fopen(paths[i], "re");
		char line[1024];

		if (f == NULL)
			continue;
		while (fgets(line, sizeof(line), f) != NULL) {
			char *v;
			size_t n;

			if (strncmp(line, key, klen) != 0 ||
			    line[klen] != '=')
				continue;
			v = line + klen + 1;
			n = strcspn(v, "\r\n");
			if (n >= cap)
				n = cap - 1;
			memcpy(out, v, n);
			out[n] = 0;
			fclose(f);
			return n > 0 ? 0 : -1;
		}
		fclose(f);
	}
	{
		char cmd[128];
		FILE *p;

		snprintf(cmd, sizeof(cmd),
			 "getprop %s 2>/dev/null", key);
		p = popen(cmd, "r");
		if (p != NULL) {
			if (fgets(out, (int)cap, p) != NULL) {
				size_t n = strcspn(out, "\r\n");

				out[n] = 0;
				pclose(p);
				return n > 0 ? 0 : -1;
			}
			pclose(p);
		}
	}
	return -1;
}

static int str_contains_ci(const char *haystack, const char *needle)
{
	size_t nlen = strlen(needle);

	if (nlen == 0)
		return 1;
	for (; *haystack != 0; haystack++) {
		size_t i;

		for (i = 0; i < nlen; i++) {
			char a = haystack[i];
			char b = needle[i];

			if (a >= 'A' && a <= 'Z')
				a = (char)(a - 'A' + 'a');
			if (b >= 'A' && b <= 'Z')
				b = (char)(b - 'A' + 'a');
			if (a != b)
				break;
		}
		if (i == nlen)
			return 1;
	}
	return 0;
}

/* OnePlus devices default to unloading the vendor kernel security guard
 * after KernelSU is live (same behavior as onekeyjb's
 * "越狱后卸载内核安全防护").  OPPO/realme/other brands stay opt-in. */
static int device_oneplus_default(void)
{
	char brand[128] = "";
	char model[128] = "";

	(void)read_prop_value("ro.product.brand", brand, sizeof(brand));
	(void)read_prop_value("ro.product.model", model, sizeof(model));
	if (brand[0] == 0)
		(void)read_prop_value("ro.product.manufacturer", brand,
				      sizeof(brand));
	return str_contains_ci(brand, "oneplus") ||
	       str_contains_ci(model, "PYB110");
}

static int unload_guard_enabled(int argc, char **argv)
{
	const char *env = getenv("UAR_UNLOAD_GUARD");
	int i;

	for (i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--unload-guard") == 0 ||
		    strcmp(argv[i], "unload_guard=1") == 0 ||
		    strcmp(argv[i], "unload-guard=1") == 0)
			return 1;
		if (strcmp(argv[i], "--no-unload-guard") == 0 ||
		    strcmp(argv[i], "unload_guard=0") == 0 ||
		    strcmp(argv[i], "unload-guard=0") == 0)
			return 0;
	}
	if (env != NULL && env[0] != 0) {
		if (strcmp(env, "1") == 0 || strcmp(env, "true") == 0 ||
		    strcmp(env, "yes") == 0)
			return 1;
		if (strcmp(env, "0") == 0 || strcmp(env, "false") == 0 ||
		    strcmp(env, "no") == 0)
			return 0;
	}
	return device_oneplus_default();
}

static void unload_kernel_guard(int argc, char **argv)
{
	int want = unload_guard_enabled(argc, argv);
	long rc;
	int err;

	if (!want) {
		logline("UNLOAD_GUARD=disabled\n");
		return;
	}
	/* Do not rely on /proc/modules or the module_live() readback: after a
	 * fresh late-load SELinux may already be enforcing and deny those reads.
	 * delete_module() returns ENOENT when the module is not loaded. */
	errno = 0;
	rc = syscall(SYS_delete_module, UNLOAD_GUARD_MODULE, O_NONBLOCK);
	err = errno;
	if (rc == 0) {
		logline("UNLOAD_GUARD=ok module=%s\n",
			UNLOAD_GUARD_MODULE);
	} else if (err == ENOENT) {
		logline("UNLOAD_GUARD=absent module=%s errno=%d\n",
			UNLOAD_GUARD_MODULE, err);
	} else {
		logline("UNLOAD_GUARD=fail module=%s rc=%ld errno=%d\n",
			UNLOAD_GUARD_MODULE, rc, err);
	}
}

int main(int argc, char **argv)
{
	const char *marker = argc > 1 ? argv[1] : DEFAULT_MARKER;
	const char *slash = strrchr(marker, '/');
	const char *package_env = getenv("KSU_PACKAGE");
	const char *package = package_env != NULL && package_env[0] != '\0'
			      ? package_env : DEFAULT_PACKAGE;
	char ksud[1024] = "";
	char mline[512] = "";
	char rel[256] = "";
	char kmi[128] = "";
	int live, have_kmi;
	int vector_armed = 0;

	if (slash != NULL) {
		size_t dlen = (size_t)(slash - marker + 1);

		if (dlen < sizeof(g_late_log) - 32) {
			snprintf(g_late_log, sizeof(g_late_log),
				 "%.*sksu_late_load.log", (int)dlen, marker);
		}
	}
	{
		int nullfd = open("/dev/null", O_RDWR | O_CLOEXEC);

		if (nullfd >= 0) {
			if (fcntl(STDIN_FILENO, F_GETFD) < 0)
				dup2(nullfd, STDIN_FILENO);
			if (fcntl(STDOUT_FILENO, F_GETFD) < 0)
				dup2(nullfd, STDOUT_FILENO);
			if (fcntl(STDERR_FILENO, F_GETFD) < 0)
				dup2(nullfd, STDERR_FILENO);
			if (nullfd > 2)
				close(nullfd);
		}
	}
	logfd = open(marker, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
	if (logfd >= 0 && logfd <= 2) {
		int hi = fcntl(logfd, F_DUPFD_CLOEXEC, 3);

		if (hi >= 0) {
			close(logfd);
			logfd = hi;
		}
	}
	if (logfd >= 0)
		(void)fchmod(logfd, 0666);
	if (logfd >= 0 && ftruncate(logfd, (off_t)MARKER_MAP_SIZE) == 0) {
		void *mapped = mmap(NULL, MARKER_MAP_SIZE,
				    PROT_READ | PROT_WRITE, MAP_SHARED,
				    logfd, 0);

		if (mapped != MAP_FAILED) {
			/* Fault all pages while still permissive. */
			memset(mapped, 0, MARKER_MAP_SIZE);
			marker_map = mapped;
			marker_map_used = 0;
		}
	}
	logline("KSU_HELPER_START pid=%d uid=%u euid=%u\n",
		(int)getpid(), (unsigned)getuid(), (unsigned)geteuid());
	logline("KSU_PACKAGE=%s\n", package);
	if (!valid_manager_package(package)) {
		logline("KSU_PACKAGE_INVALID\n");
		shrink_marker_file();
		return 1;
	}
	read_val("CTX", "/proc/self/attr/current");
	read_val("ENFORCE_BEFORE", "/sys/fs/selinux/enforce");
	{
		char statbuf[8192];

		if (read_file("/proc/self/status", statbuf,
			      sizeof(statbuf)) > 0)
			logline("STATUS_BEGIN\n%sSTATUS_END\n", statbuf);
	}

	{
		const char *src = "none";
		int proc_readable = 0, probe = 0;

		live = probe_module_state(mline, sizeof(mline), &src,
					  &proc_readable, &probe);
		logline("MODULE_LIVE_BEFORE=%d %s\n", live, mline);
		logline("MODULE_SOURCE_BEFORE=%s proc_readable=%d probe=%d\n",
			src, proc_readable, probe);
	}

	if (find_ksud(ksud, sizeof(ksud), package) != 0) {
		logline("KSUD_FIND_FAIL\n");
		logline("RESULT=KSUD_MISSING\n");
		shrink_marker_file();
		return 1;
	}
	logline("KSUD_PATH=%s\n", ksud);
	{
		int keeper_pipe[2] = { -1, -1 };
		pid_t keeper_child = -1;

		if (pipe(keeper_pipe) == 0) {
			keeper_child = fork();
			if (keeper_child == 0) {
				close(keeper_pipe[0]);
				if (logfd >= 3)
					close(logfd);
				logfd = -1;
				if (marker_map != NULL) {
					(void)munmap(marker_map, MARKER_MAP_SIZE);
					marker_map = NULL;
				}
				root_keeper_child(keeper_pipe[1]);
				_exit(0);
			}
			if (keeper_child > 0) {
				close(keeper_pipe[1]);
				keeper_pipe[1] = -1;
			} else {
				logline("ROOT_KEEPER=fail reason=fork errno=%d\n", errno);
				close(keeper_pipe[0]);
				keeper_pipe[0] = -1;
				close(keeper_pipe[1]);
				keeper_pipe[1] = -1;
			}
		} else {
			logline("ROOT_KEEPER=fail reason=pipe errno=%d\n", errno);
		}
		{
			char *vargv[] = { ksud, "--version", NULL };

			run_cmd_log("KSUD_VERSION", ksud, vargv, 5000);
		}
		/* Keep the pipe descriptors alive until just before late-load. */
		if (keeper_pipe[0] >= 0) {
			struct root_keeper_report rep;
			struct pollfd pfd;
			ssize_t got = -1;

			memset(&rep, 0, sizeof(rep));
			pfd.fd = keeper_pipe[0];
			pfd.events = POLLIN;
			if (poll(&pfd, 1, 8000) > 0)
				got = read(keeper_pipe[0], &rep,
					   sizeof(rep));
			close(keeper_pipe[0]);
			keeper_pipe[0] = -1;
			if (got == (ssize_t)sizeof(rep)) {
				logline("ROOT_KEEPER=held held=%lld pids=%lld errors=%lld scan_errors=%lld child_pid=%d\n",
					rep.copied, rep.sources, rep.errors,
					rep.scan_errors, (int)keeper_child);
			} else {
				logline("ROOT_KEEPER=fail read=%zd errno=%d child_pid=%d\n",
					got, errno, (int)keeper_child);
			}
		}
	}

	if (read_file("/proc/sys/kernel/osrelease", rel, sizeof(rel)) <= 0) {
		FILE *u = popen("uname -r", "r");

		if (u != NULL) {
			if (fgets(rel, sizeof(rel), u) != NULL) {
				/* keep */
			}
			pclose(u);
		}
	}
	while (strlen(rel) &&
	       (rel[strlen(rel) - 1] == '\n' ||
		rel[strlen(rel) - 1] == '\r'))
		rel[strlen(rel) - 1] = 0;
	logline("RELEASE=%s\n", rel);
	/* FinaSU splits its 6.18 modules by kg generation; other managers
	 * (including official KernelSU) use ksud's own KMI auto-detection. */
	have_kmi = strcmp(package, DEFAULT_PACKAGE) == 0 ?
		   derive_kmi(rel, kmi, sizeof(kmi)) == 0 : 0;
	logline("KMI=%s have=%d\n", have_kmi ? kmi : "(auto)", have_kmi);

	/* Finishing steps that only touch /data/adb are done while SELinux is
	 * still permissive: loading kernelsu.ko makes KernelSU flip SELinux to
	 * enforcing, after which a u:r:kernel:s0 helper can be denied writes to
	 * app-private marker files and /data/adb. */
	(void)install_ksud_if_needed(ksud);
	if (access("/data/adb/ksu/bin/su", F_OK) != 0) {
		if (symlink("/data/adb/ksud", "/data/adb/ksu/bin/su") == 0)
			logline("SYMLINK_SU=ok\n");
		else
			logline("SYMLINK_SU_FAIL errno=%d\n", errno);
	}
	if (access("/data/adb/ksu/bin/ksud", F_OK) != 0) {
		if (symlink("/data/adb/ksud", "/data/adb/ksu/bin/ksud") == 0)
			logline("SYMLINK_KSUD=ok\n");
		else
			logline("SYMLINK_KSUD_FAIL errno=%d\n", errno);
	}

	if (!live) {
		pid_t pid;

		if (!df_soft_reboot_enabled() && df_fix_vector_reboot_enabled())
			vector_armed = vector_guard_arm();
		logline("LATE_LOAD_BEGIN\n");
		unlink(g_late_log);
		pid = fork();
		if (pid == 0) {
			int lf = open(g_late_log, O_WRONLY | O_CREAT |
				      O_TRUNC | O_CLOEXEC, 0666);

			if (lf >= 0) {
				dup2(lf, 1);
				dup2(lf, 2);
				close(lf);
			}
			setenv("PATH",
			       "/system/bin:/system/xbin:/vendor/bin:/sbin:/data/adb/ksu/bin",
			       1);
			setenv("HOME", "/", 1);
			setenv("ANDROID_ROOT", "/system", 1);
			setenv("ANDROID_DATA", "/data", 1);
			if (have_kmi) {
				execl(ksud, ksud, "late-load", "--allow-shell",
				      "--kmi", kmi, "--package-name",
				      package, (char *)NULL);
			} else {
				execl(ksud, ksud, "late-load", "--allow-shell",
				      "--package-name", package,
				      (char *)NULL);
			}
			_exit(127);
		}
		if (pid < 0) {
			logline("LATE_LOAD_FORK_FAIL errno=%d\n", errno);
		} else {
			int st = 0;

			/* FinaSU late-load daemonizes early; poll for the
			 * module becoming Live instead of only waiting for
			 * the immediate parent process.  probe_module_state
			 * falls back to the KernelSU reboot-magic probe when
			 * Enforcing denies /proc/modules to u:r:kernel:s0. */
			for (int t = 0; t < 1500; t++) {
				pid_t w = waitpid(pid, &st, WNOHANG);
				const char *src = "none";
				int proc_readable = 0, probe = 0;
				int live_now = probe_module_state(
					mline, sizeof(mline), &src,
					&proc_readable, &probe);

				if (live_now) {
					live = 1;
					logline("LATE_LOAD_LIVE t=%dms source=%s proc_readable=%d probe=%d line=%s\n",
						t * 20, src, proc_readable,
						probe, mline);
					break;
				}
				if (w == pid && t > 100) {
					logline("LATE_LOAD_EXITED rc=%d t=%dms\n",
						WIFEXITED(st) ? WEXITSTATUS(st) : -1,
						t * 20);
					pid = -1;
				}
				if (pid == -1 && t > 250 && proc_readable)
					break;
				usleep(20000);
			}
			if (pid > 0) {
				pid_t w = waitpid(pid, &st, WNOHANG);

				if (w == pid)
					logline("LATE_LOAD_EXIT rc=%d\n",
						WIFEXITED(st) ? WEXITSTATUS(st) : -1);
				else
					logline("LATE_LOAD_STILL_RUNNING\n");
			}
		}
		{
			char lb[4096];
			int n = read_file(g_late_log, lb, sizeof(lb));

			if (n > 0)
				logline("LATE_LOAD_LOG_BEGIN\n%s\nLATE_LOAD_LOG_END\n",
					lb);
		}
		{
			/* Under Enforcing, reading /proc/modules is denied;
			 * probe_module_state falls back to the KernelSU
			 * reboot-magic fd probe so module state stays valid. */
			const char *src = "none";
			int proc_readable = 0, probe = 0;
			int live_now = probe_module_state(
				mline, sizeof(mline), &src,
				&proc_readable, &probe);

			if (live_now)
				live = 1;
			logline("MODULE_LIVE_AFTER_LATE_LOAD=%d %s\n",
				live_now, mline);
			logline("MODULE_SOURCE_AFTER_LATE_LOAD=%s proc_readable=%d probe=%d\n",
				src, proc_readable, probe);
		}
	}
	/* Loading kernelsu.ko switches SELinux to enforcing.  Re-open the
	 * permissive window so the post-load ksud commands and marker writes
	 * below still work; Enforcing is restored at the end either way.
	 * This must not be gated on module_live(): reading /proc/modules can
	 * itself fail once Enforcing is active.  If kernel_t lacks setenforce
	 * under enforcing, the write fails and the caller detects completion
	 * via helper exit and helper logs may stop after LATE_LOAD_BEGIN
	 * (handled by uar_61821.c). */
	{
		char eb[32];
		int en = read_file("/sys/fs/selinux/enforce", eb, sizeof(eb));
		int reopen = (en <= 0) || eb[0] != '0';

		if (reopen) {
			int e;
			char ea[32];
			int en2;

			if (en > 0) {
				while (en > 0 &&
				       (eb[en - 1] == '\n' ||
					eb[en - 1] == '\r'))
					eb[--en] = 0;
			} else {
				snprintf(eb, sizeof(eb), "ERR%d", errno);
			}
			e = write_enforce("0\n");
			en2 = read_file("/sys/fs/selinux/enforce", ea,
					sizeof(ea));
			if (en2 > 0) {
				while (en2 > 0 &&
				       (ea[en2 - 1] == '\n' ||
					ea[en2 - 1] == '\r'))
					ea[--en2] = 0;
			} else {
				snprintf(ea, sizeof(ea), "ERR%d", errno);
			}
			logline("ENFORCE_REOPEN_PERMISSIVE before=%s errno=%d after=%s\n",
				eb, e, ea);
			if (ea[0] == '0') {
				const char *src = "none";
				int proc_readable = 0, probe = 0;
				int live2 = probe_module_state(
					mline, sizeof(mline), &src,
					&proc_readable, &probe);

				logline("MODULE_LIVE_AFTER_REOPEN=%d %s\n",
					live2, mline);
				logline("MODULE_SOURCE_AFTER_REOPEN=%s proc_readable=%d probe=%d\n",
					src, proc_readable, probe);
				if (live2)
					live = 1;
			}
		}
	}

	vector_guard_restore(vector_armed);
	vector_armed = 0;

	if (live && access("/data/adb/ksud", X_OK) == 0) {
		char *argv_mark[] = { "/data/adb/ksud", "debug", "mark",
				      "refresh", NULL };
		char *argv_feat[] = { "/data/adb/ksud", "feature", "set",
				      "su_compat", "1", NULL };
		char *argv_info[] = { "/data/adb/ksud", "debug", "info", NULL };

		run_cmd_log("KSUD_MARK_REFRESH", "/data/adb/ksud", argv_mark,
			    5000);
		run_cmd_log("KSUD_FEATURE_SU_COMPAT", "/data/adb/ksud",
			    argv_feat, 5000);
		run_cmd_log("KSUD_DEBUG_INFO", "/data/adb/ksud", argv_info,
			    5000);
	}
	/* Read module state and run the su probe while still in the permissive
	 * window: after restoring Enforcing, this uid-0 u:r:kernel:s0 helper can
	 * be denied /proc/modules and /system/bin/su access. */
	{
		const char *src = "none";
		int proc_readable = 0, probe = 0;
		int live_now = probe_module_state(mline, sizeof(mline), &src,
						  &proc_readable, &probe);

		if (!live_now && g_ksu_probe_observed && !proc_readable) {
			live_now = 1;
			src = "ksu_reboot_probe_cached";
			snprintf(mline, sizeof(mline),
				 "kernelsu (ksu_reboot_probe)");
		}
		if (live_now)
			live = 1;
		logline("MODULE_LIVE_FINAL=%d %s\n", live_now, mline);
		logline("MODULE_SOURCE_FINAL=%s proc_readable=%d probe=%d live_sticky=%d\n",
			src, proc_readable, probe, live);
	}
	{
		struct stat st;

		if (stat("/system/bin/su", &st) == 0)
			logline("SYSTEM_SU size=%ld\n", (long)st.st_size);
		else
			logline("SYSTEM_SU_MISSING errno=%d\n", errno);
		if (access("/system/bin/su", X_OK) == 0) {
			char *a[] = { "/system/bin/su", "-c", "id", NULL };

			run_cmd_log("SU_SYSTEM_ID", "/system/bin/su", a, 5000);
		}
		if (access("/data/adb/ksu/bin/su", X_OK) == 0) {
			char *a[] = { "/data/adb/ksu/bin/su", "-c", "id",
				      NULL };

			run_cmd_log("SU_KSUBIN_ID", "/data/adb/ksu/bin/su", a,
				    5000);
		}
	}
	/* Optional post-jailbreak vendor guard unload (default on OnePlus). */
	unload_kernel_guard(argc, argv);
	if (live) {
		/* Same one-shot guard as DirtyFrag/UAR legacy: once root is
		 * live, Launch Root disables and boot auto-start skips. */
		int dfd = open("/dev/df", O_WRONLY | O_CREAT | O_CLOEXEC, 0600);

		if (dfd >= 0)
			close(dfd);
	}
	{
		int e = write_enforce("1\n");

		logline("ENFORCE_RESTORE errno=%d\n", e);
		read_val("ENFORCE_AFTER", "/sys/fs/selinux/enforce");
	}

	logline("RESULT=%s line=%s\n", live ? "KSU_LIVE" : "KSU_NOT_LIVE",
		mline);
	logline("KSU_HELPER_DONE\n");
	/* Shrink the pre-sized marker when still permissive; under Enforcing
	 * this fails and the trailing zeros are harmless to the line parser. */
	shrink_marker_file();
	if (logfd >= 0)
		close(logfd);
	return live ? 0 : 1;
}
