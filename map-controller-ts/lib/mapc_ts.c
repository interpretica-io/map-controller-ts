/** @file
 * @brief map-controller-ts: context, the DUT container and its processes
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#define TE_LGR_USER "MAPC TS"

#include "te_config.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "te_defs.h"
#include "te_str.h"
#include "te_string.h"
#include "te_sleep.h"
#include "te_mi_log.h"
#include "logger_api.h"
#include "rcf_api.h"
#include "tapi_test_log.h"
#include "tapi_job_factory_rpc.h"
#include "mapc_ts.h"

/* Nothing is pulled: the images are built in the lab
 * (harness/build-lab.sh). */
#define RUN_TIMEOUT_MS      60000
#define CMD_TIMEOUT_MS      30000
/* ubusd opens its socket at once; ieee1905d reads its config and opens
 * the interface in a few seconds; ASan builds are slower. */
#define UBUSD_UP_MS         1000
#define DAEMON_UP_MS        20000
#define CTRL_UP_MS          30000
#define NODE_MS             5000
#define POLL_MS             200

/*
 * Sanitizer settings of the DUT processes (decision D-8): a report ends
 * the process, no leak report at exit (the container is removed under
 * it), UBSan reports go on with a stack. The suppression file of the
 * image holds one entry for a read of libeasy at the start of the
 * controller (decision D-15).
 */
static const char *san_env[] = {
    "ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:handle_segv=1:"
    "print_cmdline=1:suppressions=/etc/map-controller-ts/asan.supp",
    "UBSAN_OPTIONS=print_stacktrace=1",
};

/* Lines that any DUT process may print on a fault. */
#define RE_SAN      "ERROR: AddressSanitizer: ([A-Za-z-]+)"
#define RE_ACCESS   "(READ|WRITE) of size [0-9]+"
#define RE_FRAME    "#[0-9]+ 0x[0-9a-f]+ in ([A-Za-z_][A-Za-z_0-9]*)"
#define RE_FORTIFY  "(stack smashing detected|buffer overflow detected|" \
                    "free\\(\\): [a-z ]+|double free[a-z ()]*|"           \
                    "malloc\\(\\): [a-z ]+|corrupted [a-z ]+)"

static const char *ctrl_re[MAPC_TS_L_NUM] = {
    [MAPC_TS_L_READY] = "Published 'map\\.controller' object",
    [MAPC_TS_L_SAN] = RE_SAN,
    [MAPC_TS_L_ACCESS] = RE_ACCESS,
    [MAPC_TS_L_FRAME] = RE_FRAME,
    [MAPC_TS_L_FORTIFY] = RE_FORTIFY,
    [MAPC_TS_L_NODE] = "New 1905 device ([0-9a-f:]{17}) added",
    [MAPC_TS_L_ENTER] = "(handle_[a-z0-9_]+): [^\\n]*--->",
    [MAPC_TS_L_INVALID] = "(handle_[a-z0-9_]+): map_cmdu_validate_parse "
                          "failed",
    [MAPC_TS_L_M2_FAIL] = "(Error building m2|Error getting [a-z]+ from "
                          "wsc msg)",
    [MAPC_TS_L_CCAP_SHORT] = "(client capability report too short)",
    [MAPC_TS_L_HLD_SHORT] = "(higher layer data TLV without protocol)",
    [MAPC_TS_L_KEY_LOG] = "(option key ')",
    [MAPC_TS_L_PREF_DUMP] = ">>> ([0-9a-f:]{17}) dev_pref_opclass",
    [MAPC_TS_L_CAC_DONE] = "new cac completion radio ([0-9a-f:]{17})",
};

static const char *daemon_re[MAPC_TS_L_NUM] = {
    [MAPC_TS_L_READY] = "1905 ALID: ([0-9a-f:]{17})",
    [MAPC_TS_L_SAN] = RE_SAN,
    [MAPC_TS_L_ACCESS] = RE_ACCESS,
    [MAPC_TS_L_FRAME] = RE_FRAME,
    [MAPC_TS_L_FORTIFY] = RE_FORTIFY,
    [MAPC_TS_L_SUBSCRIBED] = "'(mapcontroller)' subscribed",
    [MAPC_TS_L_HLR] = "(i1905_handle_higherlayer_response) src",
    [MAPC_TS_L_FRAG_MISS] = "(First fragment missing) for mid",
    [MAPC_TS_L_DEFRAG] = "(cmdu_defrag)\\(\\) Enter",
    [MAPC_TS_L_SHORT_DROP] = "(Drop short 1905 frame)",
    [MAPC_TS_L_FRAG_ENQ] = "(ENQ): type",
};

static const char *ubusd_re[MAPC_TS_L_NUM] = {
    [MAPC_TS_L_SAN] = RE_SAN,
};

static te_errno
role_agent(const char *role, char *ta, size_t size)
{
    char        var[64];
    char        list[1024] = "";
    size_t      len = sizeof(list);
    const char *name;
    const char *p;
    te_errno    rc;

    TE_SPRINTF(var, "TE_MAPC_TA_%s", role);
    name = getenv(var);
    if (name == NULL || *name == '\0')
    {
        ERROR("Role %s has no agent: %s is not set (conf/env.*)", role, var);
        return TE_RC(TE_TAPI, TE_ENOENT);
    }
    rc = rcf_get_ta_list(list, &len);
    if (rc != 0)
        return rc;
    for (p = list; p < list + len && *p != '\0'; p += strlen(p) + 1)
    {
        if (strcmp(p, name) == 0)
        {
            te_strlcpy(ta, name, size);
            return 0;
        }
    }
    ERROR("Role %s: agent %s is not running", role, name);
    return TE_RC(TE_TAPI, TE_ENOENT);
}

static const char *
env_or(const char *var, const char *dflt)
{
    const char *v = getenv(var);

    return v != NULL && *v != '\0' ? v : dflt;
}

static bool
one_of(const char *v, const char *a, const char *b)
{
    return strcmp(v, a) == 0 || strcmp(v, b) == 0;
}

te_errno
mapc_ts_ctx_init(mapc_ts_ctx *ctx, const char *build, const char *san)
{
    static const uint8_t al[6] = MAPC_TS_AL_MAC;
    te_errno             rc;

    memset(ctx, 0, sizeof(*ctx));
    if (!one_of(build, "vuln", "fixed") || !one_of(san, "asan", "plain"))
    {
        ERROR("unknown build: '%s' '%s'", build, san);
        return TE_RC(TE_TAPI, TE_EINVAL);
    }
    te_strlcpy(ctx->build, build, sizeof(ctx->build));
    te_strlcpy(ctx->san, san, sizeof(ctx->san));
    /* one image per build: ieee1905d loads its extensions from a fixed
     * path in /usr/lib (decision D-11) */
    te_snprintf(ctx->image, sizeof(ctx->image), "%s:%s-%s",
                env_or("MAPC_TS_IMAGE", "aob-mapc-ts"), build, san);
    te_strlcpy(ctx->link, env_or("MAPC_TS_LINK", MAPC_TS_BRIDGE),
               sizeof(ctx->link));
    memcpy(ctx->al_mac, al, sizeof(al));
    ctx->next_peer = 0x10;
    ctx->mid = 0x1000;

    rc = role_agent("IUT", ctx->iut_ta, sizeof(ctx->iut_ta));
    if (rc == 0)
        rc = role_agent("ATT", ctx->att_ta, sizeof(ctx->att_ta));
    if (rc != 0)
        return rc;

    rc = rcf_rpc_server_get(ctx->iut_ta, "pco_iut", NULL,
                            RCF_RPC_SERVER_GET_REUSE, &ctx->iut);
    if (rc == 0)
        rc = rcf_rpc_server_get(ctx->att_ta, "pco_att", NULL,
                                RCF_RPC_SERVER_GET_REUSE, &ctx->att);
    if (rc == 0)
        rc = tapi_job_factory_rpc_create(ctx->iut, &ctx->factory);
    if (rc != 0)
    {
        ERROR("cannot set up the agents: %r", rc);
        return rc;
    }
    RING("map-controller-ts: build=%s san=%s image=%s iut=%s att=%s link=%s",
         build, san, ctx->image, ctx->iut_ta, ctx->att_ta, ctx->link);
    return 0;
}

static void
proc_stop(mapc_ts_proc *proc)
{
    if (proc->job.job == NULL)
        return;
    (void)tapi_container_job_destroy(&proc->job, 1000);
    memset(proc, 0, sizeof(*proc));
}

void
mapc_ts_ctx_fini(mapc_ts_ctx *ctx)
{
    proc_stop(&ctx->c);
    proc_stop(&ctx->d);
    proc_stop(&ctx->u);
    if (ctx->dut != NULL)
    {
        (void)tapi_container_remove(ctx->dut, CMD_TIMEOUT_MS);
        ctx->dut = NULL;
    }
    if (ctx->factory != NULL)
    {
        tapi_job_factory_destroy(ctx->factory);
        ctx->factory = NULL;
    }
}

/*
 * Count the non-zero values of "<key>": <n> from @p from up to @p end.
 * Returns the number of keys found.
 */
static unsigned int
count_flags(const char *from, const char *end, unsigned int *set)
{
    static const char *keys[] = { "\"str_support\":", "\"nstr_support\":",
                                  "\"emlsr_support\":", "\"emlmr_support\":" };
    unsigned int found = 0;
    unsigned int i;
    const char  *p;
    unsigned long v;

    for (i = 0; i < TE_ARRAY_LEN(keys); i++)
    {
        for (p = strstr(from, keys[i]); p != NULL && (end == NULL || p < end);
             p = strstr(p + 1, keys[i]))
        {
            found++;
            v = strtoul(p + strlen(keys[i]), NULL, 10);
            if (v != 0)
                (*set)++;
        }
    }
    return found;
}

te_errno
mapc_ts_rss_kb(mapc_ts_ctx *ctx, const char *name, unsigned int *kb)
{
    mapc_ts_proc_owner *procs = NULL;
    size_t              n = 0;
    size_t              i;
    unsigned int        found = 0;
    bool                no_proc = false;
    te_errno            rc;

    *kb = 0;
    rc = rpc_mapc_proc_owners(ctx->iut, &no_proc, &procs, &n);
    if (rc == 0 && no_proc)
        rc = TE_RC(TE_TAPI, TE_ENOENT);
    for (i = 0; rc == 0 && i < n; i++)
    {
        if (strcmp(procs[i].name, name) != 0)
            continue;
        found++;
        *kb = procs[i].rss_kb;
    }
    free(procs);
    if (rc == 0 && found == 0)
        rc = TE_RC(TE_TAPI, TE_ENOENT);
    if (rc == 0 && found > 1)
        rc = TE_RC(TE_TAPI, TE_EEXIST);
    return rc;
}

te_errno
mapc_ts_mlo_flags(mapc_ts_ctx *ctx, const char *ruid, unsigned int *set)
{
    /* the ubus CLI is the management interface of the controller: the
     * only way to read its radio state (decision D-16) */
    const char        *argv[] = { "ubus", "call", "map.controller",
                                  "dump_mlo_caps" };
    tapi_container_job job = TAPI_CONTAINER_JOB_INIT;
    te_string          out = TE_STRING_INIT;
    te_string          key = TE_STRING_INIT;
    const char        *r;
    const char        *next;
    int                code = -1;
    te_errno           rc;

    *set = 0;
    rc = tapi_container_job_exec(ctx->dut, argv, TE_ARRAY_LEN(argv), &job);
    if (rc == 0)
        rc = tapi_container_job_run(&job, CMD_TIMEOUT_MS, &out, NULL, &code);
    (void)tapi_container_job_destroy(&job, 1000);
    if (rc == 0 && code != 0)
    {
        ERROR("ubus call map.controller dump_mlo_caps exited with %d", code);
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    if (rc == 0)
    {
        RING("dump_mlo_caps: %s", out.ptr == NULL ? "" : out.ptr);
        te_string_append(&key, "\"ruid\": \"%s\"", ruid);
        r = out.ptr == NULL ? NULL : strstr(out.ptr, key.ptr);
        if (r == NULL)
            rc = TE_RC(TE_TAPI, TE_ENOENT);
        else
        {
            next = strstr(r + 1, "\"ruid\":");
            if (count_flags(r, next, set) != 8)
                rc = TE_RC(TE_TAPI, TE_EPROTO);
        }
    }
    te_string_free(&key);
    te_string_free(&out);
    return rc;
}

/*
 * Run the docker CLI with an argv array and return its exit status. Only
 * for what tsf-container does not wrap: the network of the DUT and a DUT
 * container left by an aborted run (decision D-5). Nothing it prints is
 * parsed.
 */
static te_errno
docker_cli(mapc_ts_ctx *ctx, const char **argv, int *exit_code)
{
    tapi_job_t         *job = NULL;
    tapi_job_channel_t *out = NULL;
    tapi_job_channel_t *err = NULL;
    tapi_job_status_t   st;
    te_errno            rc;

    rc = tapi_job_simple_create(ctx->factory, &(tapi_job_simple_desc_t){
            .program = "docker",
            .argv = argv,
            .job_loc = &job,
            .stdout_loc = &out,
            .stderr_loc = &err,
            .filters = TAPI_JOB_SIMPLE_FILTERS(
                {.use_stdout = true, .use_stderr = true,
                 .filter_name = "docker", .readable = false,
                 .log_level = TE_LL_RING, .re = ".+", .extract = 0}),
        });
    if (rc == 0)
        rc = tapi_job_start(job);
    if (rc == 0)
        rc = tapi_job_wait(job, CMD_TIMEOUT_MS, &st);
    if (rc == 0)
        *exit_code = st.type == TAPI_JOB_STATUS_EXITED ? st.value : -1;
    if (job != NULL)
        tapi_job_destroy(job, 1000);
    return rc;
}

te_errno
mapc_ts_net_ensure(mapc_ts_ctx *ctx)
{
    const char *inspect[] = { "docker", "network", "inspect", MAPC_TS_NET,
                              NULL };
    const char *create[] = { "docker", "network", "create", "--internal",
                             "-o", "com.docker.network.bridge.name="
                             MAPC_TS_BRIDGE, MAPC_TS_NET, NULL };
    int         code = -1;
    te_errno    rc;

    rc = docker_cli(ctx, inspect, &code);
    if (rc != 0 || code == 0)
        return rc;
    rc = docker_cli(ctx, create, &code);
    if (rc == 0 && code != 0)
    {
        ERROR("docker network create %s exited with %d", MAPC_TS_NET, code);
        rc = TE_RC(TE_TAPI, TE_EFAIL);
    }
    return rc;
}

te_errno
mapc_ts_net_remove(mapc_ts_ctx *ctx)
{
    const char *rm[] = { "docker", "network", "rm", MAPC_TS_NET, NULL };
    int         code = -1;

    return docker_cli(ctx, rm, &code);
}

static te_errno
proc_start(mapc_ts_ctx *ctx, mapc_ts_proc *proc, const char *name,
           const char **argv, size_t argc, const char **re)
{
    unsigned int i;
    te_errno     rc;

    te_strlcpy(proc->name, name, sizeof(proc->name));
    proc->job = (tapi_container_job)TAPI_CONTAINER_JOB_INIT;
    rc = tapi_container_job_exec(ctx->dut, argv, argc, &proc->job);
    for (i = 0; rc == 0 && i < MAPC_TS_L_NUM; i++)
    {
        if (re[i] == NULL)
            continue;
        /* every pattern with a group extracts its first group */
        rc = tapi_container_job_filter(&proc->job, true, re[i],
                                       strstr(re[i], "(") != NULL ? 1 : 0,
                                       &proc->line[i]);
    }
    if (rc == 0)
        rc = tapi_container_job_start(&proc->job);
    if (rc != 0)
        ERROR("cannot start %s in the DUT: %r", name, rc);
    return rc;
}

te_errno
mapc_ts_dut_run(mapc_ts_ctx *ctx)
{
    tapi_container_opt opt = tapi_container_default_opt;
    const char        *rm_old[] = { "docker", "rm", "-f", MAPC_TS_DUT, NULL };
    const char        *cmd[] = { "sleep", "infinity" };
    const char        *caps[] = { "NET_ADMIN", "NET_RAW" };
    /* a DUT that faults in a loop must not fill the disk of the lab with
     * its Docker log: the tests read the processes, not the log */
    const char        *extra[] = { "--log-driver", "none" };
    int                code = -1;
    te_errno           rc;

    /* a DUT container left by an aborted run */
    rc = docker_cli(ctx, rm_old, &code);
    if (rc != 0)
        return rc;

    opt.image = ctx->image;
    opt.name = MAPC_TS_DUT;
    opt.network = MAPC_TS_NET;
    opt.command = cmd;
    opt.n_command = TE_ARRAY_LEN(cmd);
    opt.env = san_env;
    opt.n_env = TE_ARRAY_LEN(san_env);
    opt.caps_add = caps;
    opt.n_caps_add = TE_ARRAY_LEN(caps);
    opt.extra_args = extra;
    opt.n_extra_args = TE_ARRAY_LEN(extra);
    opt.memory = "1g";
    opt.cpus = "2";
    rc = tapi_container_run(ctx->factory, &opt, RUN_TIMEOUT_MS, &ctx->dut);
    if (rc != 0)
    {
        ERROR("cannot run the DUT container from %s: %r", ctx->image, rc);
        return rc;
    }
    return 0;
}

te_errno
mapc_ts_dut_start(mapc_ts_ctx *ctx)
{
    te_errno rc = mapc_ts_dut_run(ctx);

    return rc != 0 ? rc : mapc_ts_dut_procs(ctx);
}

te_errno
mapc_ts_dut_procs(mapc_ts_ctx *ctx)
{
    const char        *uargv[] = { "ubusd" };
    /* -d -d: the trace level, where the handlers name themselves (D-10) */
    const char        *dargv[] = { "ieee1905d", "-d", "-d" };
    /* -d: no daemon; -v x5: the trace level of the controller */
    const char        *cargv[] = { "mapcontroller", "-d", "-v", "-v", "-v",
                                   "-v", "-v" };
    te_errno           rc;

    rc = proc_start(ctx, &ctx->u, "ubusd", uargv, TE_ARRAY_LEN(uargv),
                    ubusd_re);
    if (rc != 0)
        return rc;
    te_motivated_msleep(UBUSD_UP_MS, "let ubusd open its socket");

    rc = proc_start(ctx, &ctx->d, "ieee1905d", dargv, TE_ARRAY_LEN(dargv),
                    daemon_re);
    if (rc != 0)
        return rc;
    if (!mapc_ts_wait_line(&ctx->d, MAPC_TS_L_READY, DAEMON_UP_MS))
    {
        ERROR("ieee1905d did not come up");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }

    rc = proc_start(ctx, &ctx->c, "mapcontroller", cargv,
                    TE_ARRAY_LEN(cargv), ctrl_re);
    if (rc != 0)
        return rc;
    if (!mapc_ts_wait_line(&ctx->c, MAPC_TS_L_READY, CTRL_UP_MS) ||
        !mapc_ts_wait_line(&ctx->d, MAPC_TS_L_SUBSCRIBED, CTRL_UP_MS))
    {
        ERROR("the controller did not register with ieee1905d");
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    /* the controller makes a node for its own AL first */
    (void)mapc_ts_wait_line(&ctx->c, MAPC_TS_L_NODE, NODE_MS);
    RING("DUT up: %s", ctx->image);
    return 0;
}

bool
mapc_ts_proc_alive(mapc_ts_proc *proc)
{
    return proc->job.job != NULL && tapi_job_is_running(proc->job.job);
}

static void
seen_add(mapc_ts_seen *seen, const char *text)
{
    char *end = NULL;
    long  v;

    if (seen->n == 0)
        te_strlcpy(seen->first, text, sizeof(seen->first));
    seen->n++;
    v = strtol(text, &end, 10);
    if (end != text && v > seen->max)
        seen->max = v;
}

void
mapc_ts_seen_read(mapc_ts_proc *proc, mapc_ts_line line, int timeout_ms,
                  mapc_ts_seen *seen)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    memset(seen, 0, sizeof(*seen));
    seen->max = -1;
    if (proc->job.job == NULL || proc->line[line] == NULL)
        return;
    while (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]),
                            timeout_ms, &buf) == 0)
    {
        if (buf.data.len > 0)
            seen_add(seen, buf.data.ptr);
        te_string_reset(&buf.data);
        timeout_ms = 100;
    }
    te_string_free(&buf.data);
}

bool
mapc_ts_wait_text(mapc_ts_proc *proc, mapc_ts_line line, const char *what,
                  int timeout_ms)
{
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;
    int               waited;
    bool              got = false;

    if (proc->job.job == NULL || proc->line[line] == NULL)
        return false;
    for (waited = 0; waited < timeout_ms && !got; waited += POLL_MS)
    {
        if (tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[line]), POLL_MS,
                             &buf) == 0)
        {
            if (what == NULL ||
                (buf.data.ptr != NULL && strstr(buf.data.ptr, what) != NULL))
                got = true;
        }
        else if (!tapi_job_is_running(proc->job.job))
        {
            break;
        }
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    return got;
}

bool
mapc_ts_wait_line(mapc_ts_proc *proc, mapc_ts_line line, int timeout_ms)
{
    return mapc_ts_wait_text(proc, line, NULL, timeout_ms);
}

void
mapc_ts_outcome_get(mapc_ts_proc *proc, int timeout_ms, mapc_ts_outcome *out)
{
    tapi_job_status_t st;
    mapc_ts_seen      seen;
    tapi_job_buffer_t buf = TAPI_JOB_BUFFER_INIT;

    memset(out, 0, sizeof(*out));
    out->frames = (te_string)TE_STRING_INIT;
    out->exit_code = -1;
    if (proc->job.job == NULL)
        return;

    if (timeout_ms > 0)
        (void)tapi_job_wait(proc->job.job, timeout_ms, &st);
    out->running = tapi_job_is_running(proc->job.job);
    /* docker exec gives 128 + signal for a process a signal ended */
    if (!out->running &&
        tapi_job_wait(proc->job.job, 0, &st) == 0 &&
        st.type == TAPI_JOB_STATUS_EXITED)
        out->exit_code = st.value;

    mapc_ts_seen_read(proc, MAPC_TS_L_SAN, 500, &seen);
    if (seen.n > 0)
    {
        out->san = true;
        te_strlcpy(out->san_kind, seen.first, sizeof(out->san_kind));
    }
    mapc_ts_seen_read(proc, MAPC_TS_L_ACCESS, 200, &seen);
    if (seen.n > 0)
        te_strlcpy(out->access, seen.first, sizeof(out->access));
    mapc_ts_seen_read(proc, MAPC_TS_L_FORTIFY, 200, &seen);
    if (seen.n > 0)
        te_strlcpy(out->fortify, seen.first, sizeof(out->fortify));
    while (proc->line[MAPC_TS_L_FRAME] != NULL &&
           tapi_job_receive(TAPI_JOB_CHANNEL_SET(proc->line[MAPC_TS_L_FRAME]),
                            200, &buf) == 0)
    {
        if (buf.data.len > 0)
            te_string_append(&out->frames, "%s\n", buf.data.ptr);
        te_string_reset(&buf.data);
    }
    te_string_free(&buf.data);
    RING("%s: running=%d exit=%d san=%s %s fortify='%s' frames:\n%s",
         proc->name, out->running, out->exit_code,
         out->san ? out->san_kind : "-", out->access, out->fortify,
         te_string_value(&out->frames));
}

bool
mapc_ts_outcome_has_frame(const mapc_ts_outcome *out, const char *func)
{
    const char *p = out->frames.ptr;
    size_t      len = strlen(func);

    while (p != NULL && *p != '\0')
    {
        const char *eol = strchr(p, '\n');
        size_t      l = eol != NULL ? (size_t)(eol - p) : strlen(p);

        if (l == len && strncmp(p, func, len) == 0)
            return true;
        p = eol != NULL ? eol + 1 : NULL;
    }
    return false;
}

void
mapc_ts_outcome_top_frame(const mapc_ts_outcome *out, char *buf, size_t size)
{
    /* Frames of libc, of the sanitizer runtime and the byte and TLV
     * accessors of libeasy and libieee1905: the verdict names the first
     * function of the code under test */
    static const char *skip[] = { "mem", "str", "__", "malloc", "free",
                                  "calloc", "realloc", "buf_get_",
                                  "buf_put_", "tlv_length", "hwaddr_",
                                  "printf_common", NULL };
    const char *p = out->frames.ptr;

    snprintf(buf, size, "an unknown function");
    while (p != NULL && *p != '\0')
    {
        const char   *eol = strchr(p, '\n');
        size_t        l = eol != NULL ? (size_t)(eol - p) : strlen(p);
        unsigned int  i;

        for (i = 0; skip[i] != NULL; i++)
        {
            if (strncmp(p, skip[i], strlen(skip[i])) == 0)
                break;
        }
        if (skip[i] == NULL && l > 0)
        {
            snprintf(buf, size, "%.*s", (int)l, p);
            return;
        }
        p = eol != NULL ? eol + 1 : NULL;
    }
}

void
mapc_ts_outcome_free(mapc_ts_outcome *out)
{
    /* A test zeroes the outcome first: the string may never have been set. */
    if (out->frames.ptr != NULL)
        te_string_free(&out->frames);
}

void
mapc_ts_outcome_log(const char *who, const mapc_ts_outcome *out)
{
    if (out->running && !out->san)
        return;
    TEST_ARTIFACT("%s: exit status %d%s%s%s%s%s%s", who, out->exit_code,
                  out->san ? ", AddressSanitizer " : "",
                  out->san ? out->san_kind : "",
                  out->access[0] != '\0' ? ", " : "", out->access,
                  out->fortify[0] != '\0' ? ", glibc: " : "", out->fortify);
    if (out->frames.len > 0)
        TEST_ARTIFACT("%s: sanitizer stack (function names):\n%s", who,
                      te_string_value(&out->frames));
}

void
mapc_ts_new_peer(mapc_ts_ctx *ctx, uint8_t mac[6])
{
    mac[0] = 0x02;
    mac[1] = 0xaa;
    mac[2] = 0xbb;
    mac[3] = 0xcc;
    mac[4] = 0x00;
    mac[5] = (uint8_t)ctx->next_peer++;
}

te_errno
mapc_ts_send(mapc_ts_ctx *ctx, const mapc_ts_frames *fr, unsigned int gap_us)
{
    unsigned int sent = 0;
    int          err = 0;
    te_errno     rc;

    rc = rpc_mapc_l2_send(ctx->att, ctx->link, fr, gap_us, &sent, &err);
    if (rc == 0 && sent != fr->n)
    {
        ERROR("%u of %zu frames sent on %s, errno %d", sent, fr->n,
              ctx->link, err);
        rc = TE_RC(TE_TAPI, TE_EIO);
    }
    return rc;
}

te_errno
mapc_ts_hello(mapc_ts_ctx *ctx, const uint8_t peer[6], uint8_t profile)
{
    mapc_ts_frames fr = MAPC_TS_FRAMES_INIT;
    char           mac[18];
    te_errno       rc;

    mapc_ts_topo_disc(&fr, peer, ctx->mid++);
    rc = mapc_ts_send(ctx, &fr, 0);
    mapc_ts_frames_free(&fr);
    if (rc != 0)
        return rc;
    te_motivated_msleep(300, "let ieee1905d learn the neighbour");

    mapc_ts_search(&fr, peer, profile, ctx->mid++);
    rc = mapc_ts_send(ctx, &fr, 0);
    mapc_ts_frames_free(&fr);
    if (rc != 0)
        return rc;
    te_snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                peer[0], peer[1], peer[2], peer[3], peer[4], peer[5]);
    if (!mapc_ts_wait_text(&ctx->c, MAPC_TS_L_NODE, mac, NODE_MS))
    {
        ERROR("the controller made no node for %s", mac);
        return TE_RC(TE_TAPI, TE_ETIMEDOUT);
    }
    return 0;
}

bool
mapc_ts_serves(mapc_ts_ctx *ctx, int timeout_ms)
{
    uint8_t peer[6];
    int     waited;

    for (waited = 0; waited < timeout_ms; waited += NODE_MS)
    {
        if (!mapc_ts_proc_alive(&ctx->c) || !mapc_ts_proc_alive(&ctx->d))
            return false;
        mapc_ts_new_peer(ctx, peer);
        if (mapc_ts_hello(ctx, peer, 2) == 0)
            return true;
    }
    return false;
}

/* A fault can come a little after the handler: the controller handles a
 * CMDU in a timer or after a ubus round trip. */
#define SETTLE_MS   3000
#define SERVES_MS   15000

static void
fault_text(const char *who, const mapc_ts_outcome *out, char *buf,
           size_t size)
{
    char func[128];
    char access[40] = "";

    mapc_ts_outcome_top_frame(out, func, sizeof(func));
    /* the filter keeps READ or WRITE: the size changes with the input */
    if (out->access[0] != '\0')
        te_snprintf(access, sizeof(access), " %s", out->access);
    if (out->san)
        te_snprintf(buf, size, "%s ended: AddressSanitizer %s%s in %s", who,
                    out->san_kind, access, func);
    else if (out->fortify[0] != '\0')
        te_snprintf(buf, size, "%s ended: glibc %s", who, out->fortify);
    else
        te_snprintf(buf, size, "%s ended with status %d", who,
                    out->exit_code);
}

bool
mapc_ts_judge(mapc_ts_ctx *ctx, bool reached, char *verdict, size_t size)
{
    mapc_ts_outcome d;
    mapc_ts_outcome c;
    bool            fail = true;

    te_motivated_msleep(SETTLE_MS, "let a late fault of the DUT show");
    mapc_ts_outcome_get(&ctx->d, 0, &d);
    mapc_ts_outcome_get(&ctx->c, 2000, &c);
    mapc_ts_outcome_log("ieee1905d", &d);
    mapc_ts_outcome_log("mapcontroller", &c);

    if ((!d.running || d.san) && (!c.running || c.san))
    {
        char first[256];

        fault_text("ieee1905d", &d, first, sizeof(first));
        ERROR_VERDICT("%s", first);
        fault_text("mapcontroller", &c, verdict, size);
    }
    else if (!d.running || d.san)
    {
        fault_text("ieee1905d", &d, verdict, size);
    }
    else if (!c.running || c.san)
    {
        fault_text("mapcontroller", &c, verdict, size);
    }
    else if (!reached)
    {
        te_strlcpy(verdict, "trace.target-not-reached", size);
    }
    else if (!mapc_ts_serves(ctx, SERVES_MS))
    {
        te_strlcpy(verdict, "the DUT stops serving: no node for a new agent",
                   size);
    }
    else
    {
        fail = false;
    }
    mapc_ts_outcome_free(&d);
    mapc_ts_outcome_free(&c);
    return fail;
}

void
mapc_ts_chart(const char *tool, const char *name, const char *title,
              double value)
{
    te_mi_logger *logger = NULL;

    if (te_mi_logger_meas_create(tool, &logger) != 0 || logger == NULL)
        return;
    te_mi_logger_add_meas(logger, NULL, TE_MI_MEAS_RPS, name,
                          TE_MI_MEAS_AGGR_SINGLE, value,
                          TE_MI_MEAS_MULTIPLIER_PLAIN);
    te_mi_logger_add_meas_view(logger, NULL, TE_MI_MEAS_VIEW_LINE_GRAPH,
                               name, title);
    te_mi_logger_meas_graph_axis_add_name(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_X, TE_MI_GRAPH_AUTO_SEQNO);
    te_mi_logger_meas_graph_axis_add(logger, NULL,
                               TE_MI_MEAS_VIEW_LINE_GRAPH, name,
                               TE_MI_GRAPH_AXIS_Y, TE_MI_MEAS_RPS, name);
    te_mi_logger_destroy(logger);
}

void
mapc_ts_issues_by_dir(const tapi_kernel_issues *src, tapi_kernel_issues *dst)
{
    size_t i;

    tapi_kernel_issues_log(src);
    for (i = 0; i < tapi_kernel_issues_count(src); i++)
    {
        const tapi_kernel_issue *is = te_vec_get(&src->items, i);
        const char              *slash = strrchr(is->subject, '/');
        char                     dir[256];

        if (slash == NULL || slash == is->subject)
            te_strlcpy(dir, is->subject, sizeof(dir));
        else
            te_snprintf(dir, sizeof(dir), "%.*s",
                        (int)(slash - is->subject), is->subject);
        tapi_kernel_issues_add(dst, is->check, dir, "%s", is->subject);
    }
}
