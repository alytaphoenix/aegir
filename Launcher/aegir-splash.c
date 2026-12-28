/*
 * aegir-splash — minimal setuid-root launcher for the Splash inference engine.
 *
 * This is the ONLY privileged code that runs in the user's session (see
 * DESIGN.md). It exists so the engine can run as the locked-down `_splash`
 * account while still being started from the user's context (oMLX points its
 * external-engine launcher path at this binary).
 *
 * Security properties, in order of execution:
 *   1. Caller check: the real uid must be 0 or the owner uid recorded in
 *      /var/db/aegir/owner (a root-owned file, so an unprivileged user
 *      cannot nominate themselves). Everyone else is refused.
 *   2. The engine is verified before exec: the `current` symlink must be
 *      root-owned, and the resolved binary must be a root-owned regular
 *      file, not group/other-writable, with an execute bit. Fail closed.
 *   3. Privileges are dropped irreversibly to `_splash` (supplementary
 *      groups cleared, then setgid, then setuid) BEFORE exec, so the engine
 *      and anything it loads never run as root.
 *   4. The environment is rebuilt from scratch. Only caller variables named
 *      SPLASH_* or HF_* that we did not already set are passed through.
 *      DYLD_* and LD_* are never passed: the exec happens after the privilege
 *      drop, so dyld's setuid scrubbing no longer applies and
 *      DYLD_INSERT_LIBRARIES would inject attacker-controlled code into
 *      the engine process.
 *   5. No system(), no popen(), no shell anywhere in this file.
 *
 * Build:   cc -O2 -Wall -Wextra -Werror -o aegir-splash aegir-splash.c
 * Install: root:wheel mode 4755 at /Library/Aegir/bin/aegir-splash
 */

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

extern char **environ;

#define OWNER_FILE   "/var/db/aegir/owner"
#define SERVICE_USER "_splash"
#define ENGINE_DIR   "/Library/Aegir/engines/splash"
#define ENGINE_LINK  ENGINE_DIR "/current"
#define ENGINE_BIN   ENGINE_DIR "/current/splash"

/* The environment the engine always receives. Caller variables never
 * override these: build_envp() skips any caller variable whose name is
 * already present here (so HF_HUB_OFFLINE stays "1" and HF_HOME stays the
 * locked cache directory). */
static const char *const kFixedEnv[] = {
    "PATH=/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin",
    "HOME=/var/db/aegir/home",
    "TMPDIR=/var/db/aegir/tmp",
    "HF_HOME=/var/db/aegir/cache",
    "HF_HUB_OFFLINE=1",
    "LANG=C",
    "USER=" SERVICE_USER,
    "LOGNAME=" SERVICE_USER,
    "SHELL=/usr/bin/false",
    NULL
};

static void die(const char *msg)
{
    fprintf(stderr, "aegir-splash: %s\n", msg);
    exit(1);
}

static void die_errno(const char *what)
{
    int saved = errno; /* fprintf/strerror may clobber errno; report the original */
    fprintf(stderr, "aegir-splash: %s: %s\n", what, strerror(saved));
    exit(1);
}

/*
 * Read the owner uid from /var/db/aegir/owner. Fail closed on anything
 * unexpected: the file must be a root-owned regular file (verified with
 * fstat on the opened descriptor, so a swapped path cannot race us) and
 * must contain nothing but a non-negative integer plus trailing whitespace.
 */
static uid_t read_owner_uid(void)
{
    char buf[64];
    char *end;
    long val;
    ssize_t n;
    struct stat st;
    int fd;

    fd = open(OWNER_FILE, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        die_errno("cannot open " OWNER_FILE);
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        die_errno("cannot fstat " OWNER_FILE);
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != 0) {
        close(fd);
        die(OWNER_FILE " must be a regular file owned by root");
    }
    n = read(fd, buf, sizeof(buf) - 1);
    if (n < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        die_errno("cannot read " OWNER_FILE);
    }
    close(fd);
    if (n == 0)
        die(OWNER_FILE " is empty");
    buf[n] = '\0';

    errno = 0;
    val = strtol(buf, &end, 10);
    if (errno != 0 || end == buf || val < 0 || (long)(uid_t)val != val)
        die(OWNER_FILE " does not contain a valid uid");
    while (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r')
        end++;
    if (*end != '\0')
        die(OWNER_FILE " does not contain a valid uid");
    return (uid_t)val;
}

/*
 * Verify the engine before anything is exec'd. Fail closed on any anomaly.
 * Only root can create or modify these files (they live in root-owned
 * directories), so the ownership + writability checks guarantee the code we
 * exec is the code the admin installed — not something `_splash` or another
 * user swapped in.
 */
static void verify_engine(void)
{
    struct stat st;

    /* lstat: we care about the link itself — only root may choose which
     * engine version `current` points at. */
    if (lstat(ENGINE_LINK, &st) != 0)
        die_errno("cannot lstat " ENGINE_LINK);
    if (!S_ISLNK(st.st_mode))
        die(ENGINE_LINK " is not a symlink");
    if (st.st_uid != 0)
        die(ENGINE_LINK " is not owned by root");

    /* stat (follows the link): the resolved binary must be a root-owned
     * regular file, not group/other-writable, and executable. */
    if (stat(ENGINE_BIN, &st) != 0)
        die_errno("cannot stat " ENGINE_BIN);
    if (!S_ISREG(st.st_mode))
        die(ENGINE_BIN " is not a regular file");
    if (st.st_uid != 0)
        die(ENGINE_BIN " is not owned by root");
    if (st.st_mode & (S_IWGRP | S_IWOTH))
        die(ENGINE_BIN " must not be group/other-writable");
    if (!(st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)))
        die(ENGINE_BIN " has no execute bit set");
}

/*
 * Build the engine's environment from scratch — never inherit the caller's
 * environ wholesale. Fixed entries first, then pass through ONLY caller
 * variables whose name starts with SPLASH_ or HF_ and that are not already
 * set (a caller-provided HF_HUB_CACHE must win over the default so oMLX's
 * snapshot-symlink layout keeps working). DYLD_* and LD_* are explicitly
 * rejected: the exec happens after the privilege drop, so dyld's setuid
 * protections no longer apply. Returns a NULL-terminated envp; entries are
 * borrowed pointers (string literals and the still-alive environ), which
 * execve copies before this process image is replaced.
 */
static char **build_envp(void)
{
    size_t nfixed = sizeof(kFixedEnv) / sizeof(kFixedEnv[0]) - 1; /* minus NULL */
    size_t cap = nfixed + 16;
    size_t count = 0;
    char **envp = malloc(cap * sizeof(*envp));
    char **e;

    if (envp == NULL)
        die_errno("out of memory");
    for (size_t i = 0; i < nfixed; i++)
        envp[count++] = (char *)kFixedEnv[i];

    for (e = environ; *e != NULL; e++) {
        const char *eq = strchr(*e, '=');
        size_t nlen;
        int already = 0;

        if (eq == NULL)
            continue;
        nlen = (size_t)(eq - *e);

        /* Allowlist: SPLASH_* or HF_* only. Everything else is dropped. */
        if (!((nlen >= 7 && strncmp(*e, "SPLASH_", 7) == 0) ||
              (nlen >= 3 && strncmp(*e, "HF_", 3) == 0)))
            continue;
        /* Defense in depth: loader variables never pass, even though they
         * cannot match the allowlist prefixes above. */
        if ((nlen >= 5 && strncmp(*e, "DYLD_", 5) == 0) ||
            (nlen >= 3 && strncmp(*e, "LD_", 3) == 0))
            continue;

        /* Skip variables we already set (fixed entries or earlier copies). */
        for (size_t i = 0; i < count; i++) {
            const char *eq2 = strchr(envp[i], '=');
            size_t n2 = (eq2 != NULL) ? (size_t)(eq2 - envp[i]) : strlen(envp[i]);
            if (n2 == nlen && strncmp(envp[i], *e, nlen) == 0) {
                already = 1;
                break;
            }
        }
        if (already)
            continue;

        if (count + 1 >= cap) { /* keep room for the entry and the final NULL */
            char **bigger;
            cap *= 2;
            bigger = realloc(envp, cap * sizeof(*envp));
            if (bigger == NULL)
                die_errno("out of memory");
            envp = bigger;
        }
        envp[count++] = *e;
    }
    envp[count] = NULL;
    return envp;
}

/*
 * Drop privileges irreversibly, in an order that cannot be reversed:
 * supplementary groups first (otherwise the caller's group memberships —
 * e.g. admin — would survive the uid change and could read root-only
 * files), then the gid, then the uid (after setuid we are no longer root
 * and could not change groups anyway). Every return value is checked; any
 * failure aborts before exec (fail closed).
 */
static void drop_privileges(uid_t uid, gid_t gid)
{
#if defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__)
    if (setgroups(0, NULL) != 0)
        die_errno("setgroups failed");
#endif
    if (setgid(gid) != 0)
        die_errno("setgid failed");
    if (setuid(uid) != 0)
        die_errno("setuid failed");

    /* Verify the drop took effect and that we are not root. _exit(1)
     * rather than exit(1): nothing may run (atexit handlers, stdio flush)
     * after a failed privilege drop. */
    if (getuid() != uid || geteuid() != uid || getgid() != gid ||
        getegid() != gid || getuid() == 0) {
        fprintf(stderr, "aegir-splash: privilege drop verification failed\n");
        _exit(1);
    }
}

int main(int argc, char **argv)
{
    uid_t caller = getuid();
    uid_t owner;
    struct passwd *pw;
    uid_t service_uid;
    gid_t service_gid;
    char service_home[PATH_MAX];
    char caller_cwd[PATH_MAX];
    char **envp;
    char **engine_argv;
    int i;

    /* 1. Caller check: only root or the registered owner may launch the
     * engine. */
    owner = read_owner_uid();
    if (caller != 0 && caller != owner) {
        fprintf(stderr, "aegir-splash: permission denied: uid %lu is not the owner\n",
                (unsigned long)caller);
        return 1;
    }

    /* This binary must be installed setuid-root (root:wheel, mode 4755).
     * Without euid 0 the drop below cannot succeed; fail with a clear
     * message instead of a confusing setgid error. */
    if (geteuid() != 0)
        die("not running setuid-root (check install: root:wheel mode 4755)");

    /* 2. Resolve the service account while we still hold root. Copy the
     * ids out of the static struct passwd before anything else can clobber
     * it, and refuse a misconfigured service account. */
    pw = getpwnam(SERVICE_USER);
    if (pw == NULL)
        die("service account " SERVICE_USER " does not exist (run install.sh)");
    service_uid = pw->pw_uid;
    service_gid = pw->pw_gid;
    if (service_uid == 0)
        die(SERVICE_USER " must not have uid 0");
    /* Copy the home directory out of the static struct passwd too. */
    strncpy(service_home, pw->pw_dir, sizeof(service_home) - 1);
    service_home[sizeof(service_home) - 1] = '\0';

    /* Capture the caller's cwd while we can still read it; after the
     * privilege drop it may be inaccessible (see step 6b). */
    if (getcwd(caller_cwd, sizeof(caller_cwd)) == NULL)
        caller_cwd[0] = '\0';

    /* 3. Verify the engine binary before anything is exec'd. */
    verify_engine();

    /* 4. Files the engine creates (caches, temp files) must not be
     * world-readable. */
    umask(077);

    /* 5. Fresh, allowlisted environment. */
    envp = build_envp();

    /* 6. Drop privileges irreversibly, then verify the drop. After this
     * point root can never be regained — which is exactly why the exec
     * happens next, as _splash. */
    drop_privileges(service_uid, service_gid);

    /* 6b. Repair the working directory. The caller's cwd is frequently
     * inside a mode-0700 home directory, which the service account cannot
     * enter — shells and tools that call getcwd() then print
     * "Permission denied" warnings or fail outright (observed with
     * `aegir-splash --version` run from the owner's home). Prefer the
     * caller's cwd when the service account can still access it (keeps
     * relative-path behavior), else the service home, else /. */
    if (caller_cwd[0] != '\0' && chdir(caller_cwd) == 0) {
        /* caller's cwd still accessible — keep it */
    } else if (chdir(service_home) != 0) {
        chdir("/");
    }

    /* 7. Exec the real engine. argv[0] becomes "splash" so process listings
     * show the engine, not the launcher; the caller's arguments pass
     * through unchanged. */
    engine_argv = malloc(((size_t)argc + 1) * sizeof(*engine_argv));
    if (engine_argv == NULL)
        die_errno("out of memory");
    engine_argv[0] = (char *)"splash";
    for (i = 1; i < argc; i++)
        engine_argv[i] = argv[i];
    engine_argv[argc] = NULL;

    execve(ENGINE_BIN, engine_argv, envp);

    /* Only reached when execve fails. 127 is the conventional exit code
     * for "command found but not executable". */
    perror("aegir-splash: execve " ENGINE_BIN);
    return 127;
}
