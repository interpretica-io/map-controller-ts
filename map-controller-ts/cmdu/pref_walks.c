/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Walks of a Channel Preference Report past its TLVs
 *
 * ieee1905 has no CMDU validator for the Channel Preference Report, and
 * its policy sets no TLV length. handle_channel_pref_report() walks the
 * Channel Preference TLV with its op class count and the CAC Completion
 * Report TLV with its radio count, and it never compares the position
 * with the TLV length (security-ideas I-17).
 *
 * The test makes a node and a radio with op class 81 for a new Profile-2
 * agent (Profile 3 makes the AP Capability Report meet F-2 first).
 * Then it sends a Channel Preference Report with the mandatory CAC Status
 * Report TLV (no channel) and the TLV of @p report:
 * - chan_pref: Channel Preference TLV of the radio, op class 81 with no
 *   channel;
 * - cac_done: CAC Completion Report TLV, the radio with op class 115
 *   channel 36 and no pairs.
 * The TLV holds one entry and declares @p count entries.
 *
 * The controller must not read past the CMDU, stay up and still serve a
 * new agent. Target reached (D-10): the walk logged the first entry, that
 * is the preferences of the radio for chan_pref and its CAC completion for
 * cac_done. A walk that runs past the CMDU before the log line is a fault
 * of the controller, and the fault is the verdict.
 */
#define TE_TEST_NAME "cmdu/pref_walks"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapc_ts.h"

#define MT_CHAN_PREF_RPT    0x8005
#define TLV_EOM             0x00
#define TLV_CHAN_PREF       0x8b
#define TLV_CAC_DONE        0xaf
#define TLV_CAC_STATUS      0xb1

int
main(int argc, char **argv)
{
    static const uint8_t no_cac[3] = { 0, 0, 0 };
    const char     *build;
    const char     *san;
    const char     *report;
    unsigned int    count;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    mapc_ts_apcap   cap = { .r2_set = true };
    te_dbuf         t = TE_DBUF_INIT(0);
    te_dbuf         v = TE_DBUF_INIT(0);
    uint8_t         peer[6];
    uint8_t         radio[6];
    char            ruid[18];
    uint8_t         n;
    mapc_ts_line    mark;
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(report);
    TEST_GET_UINT_PARAM(count);
    n = (uint8_t)count;

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node and a radio with op class 81 for a new "
              "Profile-2 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 2) != 0)
        TEST_VERDICT("the controller made no node for the agent");
    memcpy(radio, peer, 6);
    radio[4] = 0x01;
    te_snprintf(ruid, sizeof(ruid), "%02x:%02x:%02x:%02x:%02x:%02x",
                radio[0], radio[1], radio[2], radio[3], radio[4], radio[5]);
    mapc_ts_oper_channel(&fr, ctx.al_mac, peer, radio, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    mapc_ts_frames_free(&fr);
    if (!mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                           "handle_oper_channel_report", 5000))
        TEST_VERDICT("the controller did not handle the Operating Channel "
                     "Report that makes the radio");
    mapc_ts_ap_cap_rpt(&fr, ctx.al_mac, peer, radio, &cap, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    mapc_ts_frames_free(&fr);
    if (!mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER, "handle_ap_caps_report",
                           5000))
        TEST_VERDICT("the controller did not handle the AP Capability "
                     "Report that gives the op classes of the radio");

    TEST_STEP("Send a Channel Preference Report whose %s TLV holds one "
              "entry and declares %u", report, count);
    if (strcmp(report, "chan_pref") == 0)
    {
        /* radio, op classes, then op class 81, no channel, preference */
        te_dbuf_append(&v, radio, 6);
        te_dbuf_append(&v, &n, 1);
        te_dbuf_append(&v, "\x51\x00\xf0", 3);
        mapc_ts_tlv(&t, TLV_CHAN_PREF, v.ptr, v.len);
        mark = MAPC_TS_L_PREF_DUMP;
    }
    else if (strcmp(report, "cac_done") == 0)
    {
        /* radios, then radio, op class 115, channel 36, status, no pairs */
        te_dbuf_append(&v, &n, 1);
        te_dbuf_append(&v, radio, 6);
        te_dbuf_append(&v, "\x73\x24\x00\x00", 4);
        mapc_ts_tlv(&t, TLV_CAC_DONE, v.ptr, v.len);
        mark = MAPC_TS_L_CAC_DONE;
    }
    else
    {
        TEST_FAIL("unknown report '%s'", report);
    }
    mapc_ts_tlv(&t, TLV_CAC_STATUS, no_cac, sizeof(no_cac));
    mapc_ts_tlv(&t, TLV_EOM, NULL, 0);
    mapc_ts_cmdu(&fr, ctx.al_mac, peer, MT_CHAN_PREF_RPT, ctx.mid++, false,
                 &t);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, mark, ruid, 5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&t);
    te_dbuf_free(&v);
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
