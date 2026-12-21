/** @file
 * @brief map-controller-ts: helpers shared by the tests
 *
 * Three parts:
 *
 * - the context: the Test Agents by role, the build under test and the
 *   DUT container with its three processes, ubusd, ieee1905d and
 *   mapcontroller (tsf-container, decision D-2);
 * - the wire: IEEE 1905.1 frames and the CMDUs of the tests, built on the
 *   engine (pure logic, no I/O), see mapc_ts_wire.c;
 * - the RPCs of agent/rpcs_mapc, see mapc_ts_rpc.c.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef __MAPC_TS_H__
#define __MAPC_TS_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "te_errno.h"
#include "te_dbuf.h"
#include "te_string.h"
#include "rcf_rpc.h"
#include "tapi_job.h"
#include "tapi_container.h"
#include "tapi_container_job.h"
#include "tapi_kernel_issue.h"

#ifdef __cplusplus
extern "C" {
#endif

/** AL MAC of ieee1905d in the DUT (harness/rootfs/etc/config/ieee1905). */
#define MAPC_TS_AL_MAC      { 0xaa, 0xaa, 0xaa, 0x10, 0x10, 0x10 }
/** Docker network of the DUT and the host side of its bridge (D-4). */
#define MAPC_TS_NET         "map-controller-ts"
#define MAPC_TS_BRIDGE      "mapcts0"
/** Name of the DUT container. */
#define MAPC_TS_DUT         "map-controller-ts-dut"

/** 1905 message types. */
#define MAPC_TS_MT_TOPO_DISC     0x0000
#define MAPC_TS_MT_TOPO_RESP     0x0003
#define MAPC_TS_MT_AC_SEARCH     0x0007
#define MAPC_TS_MT_AC_WSC        0x0009
#define MAPC_TS_MT_HL_RESP       0x000e
#define MAPC_TS_MT_ACK           0x8000
#define MAPC_TS_MT_AP_CAP_RPT    0x8002
#define MAPC_TS_MT_CLIENT_CAP_RPT 0x800a

/** Largest CMDU payload in one frame: 1500 - 8 bytes of CMDU header. */
#define MAPC_TS_FRAG_PAYLOAD    1492

/** Lines of the DUT processes the tests read (decision D-10). */
typedef enum mapc_ts_line {
    MAPC_TS_L_READY = 0,    /**< ctrl: registered with ieee1905;
                                 daemon: ALID known */
    MAPC_TS_L_SAN,          /**< "ERROR: AddressSanitizer: <kind>" */
    MAPC_TS_L_ACCESS,       /**< "READ|WRITE of size N" */
    MAPC_TS_L_FRAME,        /**< function name of a sanitizer stack frame */
    MAPC_TS_L_FORTIFY,      /**< glibc: stack smashing or a buffer abort */
    MAPC_TS_L_NODE,         /**< ctrl: a node made for a 1905 device */
    MAPC_TS_L_ENTER,        /**< ctrl: a CMDU handler started ("--->") */
    MAPC_TS_L_INVALID,      /**< ctrl: map_cmdu_validate_parse refused */
    MAPC_TS_L_M2_FAIL,      /**< ctrl: no M2 for an M1 */
    MAPC_TS_L_CCAP_SHORT,   /**< ctrl: Client Capability Report too short */
    MAPC_TS_L_HLD_SHORT,    /**< ctrl: Higher Layer Data without protocol */
    MAPC_TS_L_KEY_LOG,      /**< ctrl: a network key of its UCI file */
    MAPC_TS_L_PREF_DUMP,    /**< ctrl: the preferences of a radio after
                                 a Channel Preference TLV */
    MAPC_TS_L_CAC_DONE,     /**< ctrl: a CAC completion of a radio */
    MAPC_TS_L_SUBSCRIBED,   /**< daemon: the controller subscribed */
    MAPC_TS_L_HLR,          /**< daemon: a Higher Layer Response handled */
    MAPC_TS_L_FRAG_MISS,    /**< daemon: the first fragment is missing */
    MAPC_TS_L_DEFRAG,       /**< daemon: cmdu_defrag() started */
    MAPC_TS_L_SHORT_DROP,   /**< daemon: a frame shorter than a CMDU header */
    MAPC_TS_L_FRAG_ENQ,     /**< daemon: a fragment waits for reassembly */
    MAPC_TS_L_NUM
} mapc_ts_line;

/** A process in the DUT container. */
typedef struct mapc_ts_proc {
    tapi_container_job   job;
    tapi_job_channel_t  *line[MAPC_TS_L_NUM];
    char                 name[64];
} mapc_ts_proc;

/** What the lines of one kind said since they were last read. */
typedef struct mapc_ts_seen {
    unsigned int n;         /**< lines */
    long         max;       /**< largest number in them, or -1 */
    char         first[128];/**< the first one */
} mapc_ts_seen;

/** How a DUT process ended up after a test. */
typedef struct mapc_ts_outcome {
    bool        running;
    int         exit_code;      /**< exit status when not running, or -1 */
    bool        san;            /**< a sanitizer report */
    char        san_kind[64];
    char        access[32];     /**< "READ", "WRITE" or "" */
    char        fortify[64];    /**< glibc abort message or "" */
    te_string   frames;         /**< function names, one per line */
} mapc_ts_outcome;

/** Test context. */
typedef struct mapc_ts_ctx {
    char                iut_ta[64];     /**< runs Docker, as root */
    char                att_ta[64];     /**< sends frames, as root */
    rcf_rpc_server     *iut;
    rcf_rpc_server     *att;
    tapi_job_factory_t *factory;        /**< jobs on the IUT agent */
    char                build[8];       /**< "vuln" or "fixed" */
    char                san[8];         /**< "asan" or "plain" */
    char                image[160];     /**< the image of the build */
    char                link[32];       /**< interface of the attacker */
    tapi_container     *dut;
    mapc_ts_proc        u;              /**< ubusd */
    mapc_ts_proc        d;              /**< ieee1905d */
    mapc_ts_proc        c;              /**< mapcontroller */
    uint8_t             al_mac[6];
    unsigned int        next_peer;      /**< peers made up by the test */
    uint16_t            mid;            /**< next 1905 message id */
} mapc_ts_ctx;

/**
 * Resolve the agents by role (TE_MAPC_TA_IUT, TE_MAPC_TA_ATT), create the
 * RPC servers and the job factory, and select the build.
 *
 * @param ctx       Context to fill.
 * @param build     "vuln" (upstream devel) or "fixed" (the fix branches).
 * @param san       "asan" or "plain".
 */
extern te_errno mapc_ts_ctx_init(mapc_ts_ctx *ctx, const char *build,
                                 const char *san);

/** Stop the processes, remove the DUT container, free the factory. */
extern void mapc_ts_ctx_fini(mapc_ts_ctx *ctx);

/** Create the internal Docker network of the DUT when it is missing. */
extern te_errno mapc_ts_net_ensure(mapc_ts_ctx *ctx);

/** Remove the network (epilogue). */
extern te_errno mapc_ts_net_remove(mapc_ts_ctx *ctx);

/**
 * Run the DUT container of the build and start ubusd, ieee1905d and
 * mapcontroller in it, as the IOPSYS init scripts start them. Returns
 * when the controller has registered with ieee1905d.
 */
extern te_errno mapc_ts_dut_start(mapc_ts_ctx *ctx);

/**
 * Run the DUT container of the build without its processes (deployment),
 * for a test that checks the image before it starts anything.
 */
extern te_errno mapc_ts_dut_run(mapc_ts_ctx *ctx);

/** Start ubusd, ieee1905d and mapcontroller in the DUT container. */
extern te_errno mapc_ts_dut_procs(mapc_ts_ctx *ctx);

/** Read and count the lines of one kind that came within the timeout. */
extern void mapc_ts_seen_read(mapc_ts_proc *proc, mapc_ts_line line,
                              int timeout_ms, mapc_ts_seen *seen);

/** Wait for one line of a kind; false when the process ends first. */
extern bool mapc_ts_wait_line(mapc_ts_proc *proc, mapc_ts_line line,
                              int timeout_ms);

/**
 * Wait for a line of a kind whose extracted text contains @p what.
 * Lines of the kind that do not contain it are dropped.
 */
extern bool mapc_ts_wait_text(mapc_ts_proc *proc, mapc_ts_line line,
                              const char *what, int timeout_ms);

/** Whether the process still runs. */
extern bool mapc_ts_proc_alive(mapc_ts_proc *proc);

/** Collect how a process ended up: status, sanitizer report, stack. */
extern void mapc_ts_outcome_get(mapc_ts_proc *proc, int timeout_ms,
                                mapc_ts_outcome *out);

/** Whether the sanitizer stack has a frame of @p func. */
extern bool mapc_ts_outcome_has_frame(const mapc_ts_outcome *out,
                                      const char *func);

/** The first frame of the stack that belongs to the DUT code. */
extern void mapc_ts_outcome_top_frame(const mapc_ts_outcome *out, char *buf,
                                      size_t size);

extern void mapc_ts_outcome_free(mapc_ts_outcome *out);

/** Artifacts of a process that ended: status, report, stack. */
extern void mapc_ts_outcome_log(const char *who, const mapc_ts_outcome *out);

/** A locally administered MAC for a peer the test makes up. */
extern void mapc_ts_new_peer(mapc_ts_ctx *ctx, uint8_t mac[6]);

/* ------------------------------------------------------------------ */
/* The wire (mapc_ts_wire.c)                                           */
/* ------------------------------------------------------------------ */

/** Whole Ethernet frames, back to back, with their lengths. */
typedef struct mapc_ts_frames {
    te_dbuf     data;
    uint32_t   *lens;
    size_t      n;
    size_t      cap;
} mapc_ts_frames;

#define MAPC_TS_FRAMES_INIT { .data = TE_DBUF_INIT(0) }

extern void mapc_ts_frames_free(mapc_ts_frames *fr);

/** Append a TLV: type, 16-bit length, value. */
extern void mapc_ts_tlv(te_dbuf *b, uint8_t type, const void *val,
                        size_t len);

/**
 * Frames of one CMDU. @p tlvs must end with End of Message. The CMDU is
 * split in fragments of MAPC_TS_FRAG_PAYLOAD bytes when it is longer.
 *
 * @param relay     Set the relay indicator (multicast CMDUs).
 */
extern void mapc_ts_cmdu(mapc_ts_frames *fr, const uint8_t dst[6],
                         const uint8_t src[6], uint16_t mtype, uint16_t mid,
                         bool relay, const te_dbuf *tlvs);

/** One frame with the CMDU header fields as given and a raw body. */
extern void mapc_ts_raw(mapc_ts_frames *fr, const uint8_t dst[6],
                        const uint8_t src[6], uint16_t mtype, uint16_t mid,
                        uint8_t fid, uint8_t flags, const void *body,
                        size_t len);

/** Topology Discovery of @p peer: ieee1905d learns a neighbour. */
extern void mapc_ts_topo_disc(mapc_ts_frames *fr, const uint8_t peer[6],
                              uint16_t mid);

/**
 * AP-Autoconfiguration Search of an agent: the controller makes a node
 * for @p peer with the Multi-AP profile @p profile.
 */
extern void mapc_ts_search(mapc_ts_frames *fr, const uint8_t peer[6],
                           uint8_t profile, uint16_t mid);

/** What an M1 carries (wsc/m1_attr_len, validate/missing_tlv). */
typedef struct mapc_ts_m1 {
    unsigned int rf_bands_len;  /**< length of the RF Bands attribute */
    unsigned int auth_len;      /**< length of Auth Type Flags */
    bool         r2_tlvs;       /**< Profile-2 AP Capability and AP Radio
                                     Advanced Capabilities TLVs */
} mapc_ts_m1;

#define MAPC_TS_M1_VALID \
    { .rf_bands_len = 1, .auth_len = 2, .r2_tlvs = true }

/** An M1 (AP-Autoconfiguration WSC) for the radio @p ruid. */
extern void mapc_ts_m1_build(mapc_ts_frames *fr, const uint8_t dst[6],
                             const uint8_t peer[6], const uint8_t ruid[6],
                             const mapc_ts_m1 *m1, uint16_t mid);

/** Topology Response shapes (validate/missing_tlv, cmdu/client_cap). */
typedef enum mapc_ts_topo {
    MAPC_TS_TOPO_VALID = 0,     /**< Device Information, AP Operational
                                     BSS, Multi-AP Profile 3, BSS
                                     Configuration Report */
    MAPC_TS_TOPO_NO_PROFILE,    /**< ...no Multi-AP Profile TLV */
    MAPC_TS_TOPO_NO_BSS_CFG,    /**< ...no BSS Configuration Report */
    MAPC_TS_TOPO_BRIDGE,        /**< VALID plus a Device Bridging Capability
                                     of two tuples of one MAC each */
    MAPC_TS_TOPO_BRIDGE_FF,     /**< ...whose first MAC starts with 0xff */
    MAPC_TS_TOPO_NUM
} mapc_ts_topo;

/**
 * Topology Response of @p peer. With @p sta, an Associated Clients TLV
 * puts the station on @p bssid.
 */
extern void mapc_ts_topo_resp(mapc_ts_frames *fr, const uint8_t dst[6],
                              const uint8_t peer[6], mapc_ts_topo topo,
                              const uint8_t *bssid, const uint8_t *sta,
                              uint16_t mid);

/** AP Capability Report shapes. */
typedef struct mapc_ts_apcap {
    unsigned int scan_opclasses;    /**< op classes in Channel Scan
                                         Capability (declared and sent) */
    bool         r2_set;            /**< the TLVs of the R2 policy */
    unsigned int he_tlvs;           /**< AP HE Capabilities TLVs at the end */
    unsigned int he_mcs_len;        /**< length of their MCS field */
} mapc_ts_apcap;

extern void mapc_ts_ap_cap_rpt(mapc_ts_frames *fr, const uint8_t dst[6],
                               const uint8_t peer[6], const uint8_t ruid[6],
                               const mapc_ts_apcap *cap, uint16_t mid);

/**
 * 1905 ACK with @p n Error Code TLVs. Empty TLVs when @p empty, else
 * valid ones (reason code, STA MAC).
 */
extern void mapc_ts_ack(mapc_ts_frames *fr, const uint8_t dst[6],
                        const uint8_t peer[6], unsigned int n, bool empty,
                        uint16_t mid);

/**
 * Client Capability Report for @p sta on @p bssid whose Client
 * Capability Report TLV is @p len bytes long (result code, then a frame
 * body).
 */
extern void mapc_ts_client_cap_rpt(mapc_ts_frames *fr, const uint8_t dst[6],
                                   const uint8_t peer[6],
                                   const uint8_t bssid[6],
                                   const uint8_t sta[6], unsigned int len,
                                   uint16_t mid);

/**
 * Higher Layer Data from @p peer whose Higher Layer Data TLV is @p len
 * bytes long (protocol byte, then data).
 */
extern void mapc_ts_hld(mapc_ts_frames *fr, const uint8_t dst[6],
                        const uint8_t peer[6], unsigned int len,
                        uint16_t mid);

/**
 * One frame that holds the CMDU header of @p mtype, @p mid and fragment
 * 0 up to the fragment id: the flags byte is missing.
 */
extern void mapc_ts_short_head(mapc_ts_frames *fr, const uint8_t dst[6],
                               const uint8_t src[6], uint16_t mtype,
                               uint16_t mid);

/**
 * Operating Channel Report of @p peer for its radio @p radio, with one
 * op class: the controller adds the radio when it does not know it.
 */
extern void mapc_ts_oper_channel(mapc_ts_frames *fr, const uint8_t dst[6],
                                 const uint8_t peer[6],
                                 const uint8_t radio[6], uint16_t mid);

/**
 * Channel Scan Report of @p peer with the timestamp @p tsp and one
 * successful scan result of @p radio, whose one neighbour has a
 * bandwidth string of @p bw_len bytes ("20" padded with '0').
 */
extern void mapc_ts_scan_report(mapc_ts_frames *fr, const uint8_t dst[6],
                                const uint8_t peer[6],
                                const uint8_t radio[6], const char *tsp,
                                unsigned int bw_len, uint16_t mid);

/**
 * DPP Chirp Notification of @p peer with one chirp of @p flags. The hash
 * holds 2 bytes and declares @p hash_len.
 */
extern void mapc_ts_chirp(mapc_ts_frames *fr, const uint8_t dst[6],
                          const uint8_t peer[6], uint8_t flags,
                          uint8_t hash_len, uint16_t mid);

/**
 * Higher Layer Data of protocol 0xac (dynamic controller config sync)
 * from @p peer, whose M1 has a Public Key attribute that declares
 * @p pub_len bytes and holds @p pub_held bytes.
 */
extern void mapc_ts_sync_m1(mapc_ts_frames *fr, const uint8_t dst[6],
                            const uint8_t peer[6], unsigned int pub_len,
                            unsigned int pub_held, uint16_t mid);

/** Agent reports whose TLV the controller walks by its counts (F-8). */
typedef enum mapc_ts_rpt {
    MAPC_TS_RPT_BEACON = 0,     /**< Beacon Metrics Response, elements */
    MAPC_TS_RPT_OPER_CHANNEL,   /**< Operating Channel Report, op classes */
    MAPC_TS_RPT_STA_LINK,       /**< Associated STA Link Metrics, BSSs */
    MAPC_TS_RPT_ASSOC_STATUS,   /**< Association Status Notification, BSSs */
    MAPC_TS_RPT_NUM
} mapc_ts_rpt;

extern int mapc_ts_rpt_parse(const char *name);

/** Name of the handler of the controller for @p rpt (D-10). */
extern const char *mapc_ts_rpt_handler(mapc_ts_rpt rpt);

/**
 * Report @p rpt of @p peer whose TLV holds one entry and declares
 * @p count entries. The station @p sta is the subject of the Beacon
 * Metrics and STA Link Metrics reports.
 */
extern void mapc_ts_report(mapc_ts_frames *fr, const uint8_t dst[6],
                           const uint8_t peer[6], mapc_ts_rpt rpt,
                           const uint8_t sta[6], unsigned int count,
                           uint16_t mid);

/** Higher Layer Response shapes (ieee1905/hlr_ip). */
typedef enum mapc_ts_hlr {
    MAPC_TS_HLR_VALID = 0,      /**< IPv4 and IPv6 TLVs of 0 interfaces */
    MAPC_TS_HLR_IPV4_255,       /**< IPv4 TLV of 1 byte: 255 interfaces */
    MAPC_TS_HLR_IPV6_255,       /**< IPv6 TLV of 1 byte: 255 interfaces */
    MAPC_TS_HLR_NUM
} mapc_ts_hlr;

extern int mapc_ts_hlr_parse(const char *name);

extern void mapc_ts_hl_resp(mapc_ts_frames *fr, const uint8_t dst[6],
                            const uint8_t peer[6], mapc_ts_hlr hlr,
                            uint16_t mid);

/* ------------------------------------------------------------------ */
/* Sending and the steps every test takes (mapc_ts.c)                  */
/* ------------------------------------------------------------------ */

/** Send the frames from the attacker agent, @p gap_us apart. */
extern te_errno mapc_ts_send(mapc_ts_ctx *ctx, const mapc_ts_frames *fr,
                             unsigned int gap_us);

/**
 * Topology Discovery, then a Search of @p peer with @p profile: the
 * controller makes a node. Returns 0 when the node line came.
 */
extern te_errno mapc_ts_hello(mapc_ts_ctx *ctx, const uint8_t peer[6],
                              uint8_t profile);

/**
 * Whether the DUT still serves: a new peer says hello and the controller
 * makes a node for it.
 */
extern bool mapc_ts_serves(mapc_ts_ctx *ctx, int timeout_ms);

/**
 * Judge how the DUT ended up after an attack. It reads how ieee1905d and
 * the controller ended up, names a fault by its sanitizer kind, the access
 * and the first DUT function of the stack, and checks that the DUT still
 * serves a new agent. When ieee1905d and the controller both ended, the
 * fault of ieee1905d goes out as an error verdict and the one of the
 * controller comes back.
 *
 * @param reached   The test saw the line that proves the frame reached
 *                  the code under test. When it is false and nothing
 *                  ended, the verdict is trace.target-not-reached.
 * @param verdict   The verdict to fail the test with.
 *
 * @return true when the test must fail with @p verdict.
 */
extern bool mapc_ts_judge(mapc_ts_ctx *ctx, bool reached, char *verdict,
                          size_t size);

/**
 * Ask the controller, over its ubus interface (map.controller
 * dump_mlo_caps), how many of the Wi-Fi 7 mode flags of radio @p ruid
 * (str, nstr, emlsr and emlmr support of its AP and of its bSTA) are set
 * (decision D-16).
 *
 * @param ruid  The radio, as "xx:xx:xx:xx:xx:xx".
 * @param set   Number of flags that are not 0.
 *
 * @return 0, TE_ENOENT when the answer has no such radio, TE_EPROTO when
 *         the answer of the radio does not hold the 8 flags, or the error
 *         of the ubus run.
 */
extern te_errno mapc_ts_mlo_flags(mapc_ts_ctx *ctx, const char *ruid,
                                  unsigned int *set);

/**
 * Resident memory of the one process named @p name on the IUT agent (the
 * DUT container shares the process table of the host).
 *
 * @return 0, TE_ENOENT when no such process runs, TE_EEXIST when more
 *         than one runs, or the error of the RPC.
 */
extern te_errno mapc_ts_rss_kb(mapc_ts_ctx *ctx, const char *name,
                               unsigned int *kb);

/* ------------------------------------------------------------------ */
/* RPCs of agent/rpcs_mapc (mapc_ts_rpc.c)                             */
/* ------------------------------------------------------------------ */

extern te_errno rpc_mapc_l2_send(rcf_rpc_server *rpcs, const char *ifname,
                                 const mapc_ts_frames *fr,
                                 unsigned int gap_us, unsigned int *sent,
                                 int *err);

typedef struct mapc_ts_proc_owner {
    int          pid;
    unsigned int ruid;
    unsigned int euid;
    unsigned int suid;
    unsigned int fsuid;
    unsigned int rss_kb;    /**< VmRSS, 0 for a kernel thread */
    char         name[64];
} mapc_ts_proc_owner;

extern te_errno rpc_mapc_proc_owners(rcf_rpc_server *rpcs, bool *no_proc,
                                     mapc_ts_proc_owner **procs, size_t *n);

/* ------------------------------------------------------------------ */
/* Reporting                                                           */
/* ------------------------------------------------------------------ */

/** One value on a line graph of the MI log. */
extern void mapc_ts_chart(const char *tool, const char *name,
                          const char *title, double value);

/** Group issues by directory (host-baseline). */
extern void mapc_ts_issues_by_dir(const tapi_kernel_issues *src,
                                  tapi_kernel_issues *dst);

#ifdef __cplusplus
}
#endif
#endif /* __MAPC_TS_H__ */
