#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define BLKROSET   0x125d
#define KSUD_STAGE "/data/user_de/0/df.root.uar/ksud"
#define KSUD       "/data/adb/ksud"
#define PREFS_PATH "/data/user_de/0/df.root.uar/shared_prefs/dfroot.xml"
#define MODULES_DIR "/data/adb/modules"
/* JingMatrix Vector's service.sh starts its daemon during ksud late-load; the
 * daemon cannot inject into the already-running system_server and issues
 * "ctl.restart zygote" after its retries. Its restart is not gated by DFRoot's
 * soft_reboot pref, so keep this one module out of late-load when the pref is
 * off. The KernelSU "disable" marker is the same mechanism disable_modules()
 * uses below; remove it right after late-load so the module still runs on the
 * next boot. */
#define VECTOR_MOD   MODULES_DIR "/zygisk_vector"
#define VECTOR_DIS   VECTOR_MOD "/disable"
/* Sidecar marks a disable marker as DFRoot-owned so a marker left behind by a
 * reboot/crash during late-load can be reclaimed on the next run. A disable
 * marker without this sidecar is treated as an intentional user disable. */
#define VECTOR_OWN   VECTOR_MOD "/.dfroot_guard"

static int pref_bool(const char *buf, const char *key, int def)
{
    char needle[64];
    snprintf(needle, sizeof(needle), "name=\"%s\"", key);
    char *p = strstr(buf, needle);
    if (!p) return def;
    char *tag_end = strchr(p, '>');
    if (!tag_end) return def;
    char *t = strstr(p, "value=\"true\"");
    if (t && t < tag_end) return 1;
    char *f = strstr(p, "value=\"false\"");
    if (f && f < tag_end) return 0;
    return def;
}

static int run_ctx(const char *ctx, char *const argv[]);

static int read_prefs(char *su_manager, size_t su_manager_size, int *soft_reboot,
                      int *disable_modules, int *fix_vector_reboot)
{
    int fd = open(PREFS_PATH, O_RDONLY);
    if (fd < 0) return -1;

    char buf[4096];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';

    char *p = strstr(buf, "name=\"su_manager\">");
    if (!p) return -1;
    p += strlen("name=\"su_manager\">");
    char *end = strchr(p, '<');
    if (!end) return -1;
    size_t len = end - p;
    if (len == 0 || len >= su_manager_size) return -1;
    memcpy(su_manager, p, len);
    su_manager[len] = '\0';

    *soft_reboot = pref_bool(buf, "soft_reboot", 0);
    *disable_modules = pref_bool(buf, "disable_modules", 0);
    *fix_vector_reboot = pref_bool(buf, "fix_vector_reboot", 1);

    return 0;
}

static int adopt_zygote_env(void)
{
    FILE *f = popen("pidof zygote64 zygote", "r");
    if (!f) return -1;
    int pid = 0;
    fscanf(f, "%d", &pid);
    pclose(f);
    if (!pid) return -1;

    char path[32];
    snprintf(path, sizeof(path), "/proc/%d/environ", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    static char buf[16384];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    for (char *p = buf, *end = buf + n; p < end; p += strlen(p) + 1)
        putenv(p);
    return 0;
}

static int should_ro(const char *name)
{
    size_t len = strlen(name);
    if (!strcmp(name, "super"))  return 1;
    if (!strcmp(name, "misc"))   return 1;
    if (!strcmp(name, "steady")) return 1;
    if (len >= 2 && name[len - 2] == '_' &&
        (name[len - 1] == 'a' || name[len - 1] == 'b'))
        return 1;
    return 0;
}

static int set_partitions_ro(void)
{
    DIR *dir = opendir("/dev/block/by-name");
    if (!dir)
        return -1;

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (!should_ro(ent->d_name))
            continue;

        char path[128];
        snprintf(path, sizeof(path), "/dev/block/by-name/%s", ent->d_name);

        int fd = open(path, O_RDONLY);
        if (fd < 0)
            continue;

        struct stat st;
        if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)) {
            int on = 1;
            ioctl(fd, BLKROSET, &on);
        }
        close(fd);
    }

    closedir(dir);
    return 0;
}

static int late_load_running(void)
{
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    struct dirent *e;
    char path[64], buf[256];
    int found = 0;
    while ((e = readdir(d)) != NULL) {
        char *end;
        strtol(e->d_name, &end, 10);
        if (*end) continue;
        snprintf(path, sizeof(path), "/proc/%s/cmdline", e->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        int n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = '\0';
        for (int i = 0; i < n; i++)
            if (!buf[i]) buf[i] = ' ';
        if (strstr(buf, "ksud") && strstr(buf, "late-load")) {
            found = 1;
            break;
        }
    }
    closedir(d);
    return found;
}

static int run_ctx(const char *ctx, char *const argv[])
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        if (ctx) {
            int fd = open("/proc/self/attr/exec", O_WRONLY);
            if (fd >= 0) { write(fd, ctx, strlen(ctx)); close(fd); }
        }
        execv(argv[0], argv);
        _exit(127);
    }
    int status;
    waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static void touch(const char *path)
{
    int fd = open(path, O_CREAT | O_WRONLY, 0666);
    if (fd >= 0)
        close(fd);
}

static int vector_own_marker(void)
{
    int fd = open(VECTOR_OWN, O_CREAT | O_TRUNC | O_WRONLY, 0644);
    if (fd < 0)
        return -1;
    close(fd);
    return 0;
}

/* Temporarily mark only zygisk_vector disabled for this late-load.
 * Returns 1 if this call owns the marker (so it must be removed), 0 if the
 * module is absent or was already disabled by the user, -1 on error. */
static int vector_guard_arm(void)
{
    struct stat st;
    if (stat(VECTOR_MOD, &st) != 0 || !S_ISDIR(st.st_mode))
        return 0;
    if (access(VECTOR_DIS, F_OK) == 0) {
        if (access(VECTOR_OWN, F_OK) != 0) {
            touch("/dev/dfv2");
            return 0;
        }
        /* Stale DFRoot-owned marker from an interrupted run: drop it and arm
         * a fresh one so this late-load restores the module afterwards. */
        if (unlink(VECTOR_DIS) != 0) {
            touch("/dev/dfve1");
            return -1;
        }
        touch("/dev/dfv3");
    }
    if (vector_own_marker() != 0) {
        touch("/dev/dfve1");
        return -1;
    }
    int fd = open(VECTOR_DIS, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (fd < 0) {
        unlink(VECTOR_OWN);
        touch("/dev/dfve1");
        return -1;
    }
    close(fd);
    touch("/dev/dfv0");
    return 1;
}

static void vector_guard_restore(int armed)
{
    if (armed != 1)
        return;
    if (unlink(VECTOR_DIS) == 0 && access(VECTOR_DIS, F_OK) != 0) {
        unlink(VECTOR_OWN);
        touch("/dev/dfv1");
        return;
    }
    /* ksud late-load switches SELinux back to enforcing; the init-context
     * bootstrap can then be denied unlinking the marker. Retry with the ksu
     * domain, the same transition the soft-reboot branch below uses. */
    if (run_ctx("u:r:ksu:s0",
                (char *[]){ "/system/bin/rm", "-f", VECTOR_DIS, VECTOR_OWN, NULL }) == 0 &&
        access(VECTOR_DIS, F_OK) != 0) {
        unlink(VECTOR_OWN);
        touch("/dev/dfv1");
    } else {
        touch("/dev/dfve0");
    }
}

/* Mark every installed module disabled before ksud runs. A broken module
 * otherwise loads on the next boot and bootloops the device. */
static int disable_modules(void)
{
    DIR *dir = opendir(MODULES_DIR);
    if (!dir)
        return -1;

    struct dirent *ent;
    while ((ent = readdir(dir))) {
        if (ent->d_name[0] == '.')
            continue;
        char path[256];
        snprintf(path, sizeof(path), MODULES_DIR "/%s/disable", ent->d_name);
        touch(path);
    }
    closedir(dir);
    return 0;
}

int main(void)
{
    touch("/dev/dfm1");
    char su_manager[256];
    int soft_reboot, disable_mods, fix_vector_reboot;
    if (read_prefs(su_manager, sizeof(su_manager), &soft_reboot, &disable_mods,
                   &fix_vector_reboot) != 0) {
        touch("/dev/dfme0");
        return 1;
    }

    touch("/dev/dfm2");
    if (adopt_zygote_env())
        touch("/dev/dfmw0");

    touch("/dev/dfm3");
    if (set_partitions_ro())
        touch("/dev/dfmw1");

    if (disable_mods) {
        touch("/dev/dfm4");
        if (disable_modules()) {
            touch("/dev/dfme1");
            return 1;
        }
    }

    int vector_armed = 0;
    if (!soft_reboot && fix_vector_reboot && !disable_mods)
        vector_armed = vector_guard_arm();

    touch("/dev/dfm5");    
    int late_rc = run_ctx(NULL, (char *[]){ KSUD_STAGE, "late-load", "--package-name", su_manager, NULL });
    if (vector_armed > 0) {
        /* Give ksud's module-script launcher a moment to finish, then put the
         * module back. If ksud is still alive, wait for it (bounded). */
        for (int i = 0; i < 20 && late_load_running(); i++)
            usleep(100000);
        usleep(200000);
        vector_guard_restore(vector_armed);
    }
    if (late_rc == 0) {
        touch("/dev/dfm6");
        if (soft_reboot) {
            while (late_load_running()) sleep(1);
            run_ctx("u:r:ksu:s0", (char *[]){ KSUD, "soft-reboot", NULL });
        }
    } else {
        touch("/dev/dfme2");
    }
        
    return 0;
}
