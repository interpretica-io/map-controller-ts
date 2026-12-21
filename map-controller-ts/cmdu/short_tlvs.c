/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Short TLVs of agent CMDUs that ieee1905 does not check
 *
 * ieee1905 has no validator for the CMDUs below, and their handlers read
 * the TLVs with fixed offsets or with counts from the TLV (security-ideas
 * I-17, I-19). On the lab these reads stayed inside the CMDU buffer, which
 * the controller allocates 128 bytes longer than the TLVs. The test keeps
 * that result: it makes a node and a radio for a new agent and sends the
 * CMDU of @p report with its TLV of shape @p shape:
 * - btm: Client Steering BTM Report, Steering BTM Report TLV;
 * - tunneled: Tunneled, Source Info TLV;
 * - unassoc: Unassociated STA Link Metrics Response, its TLV;
 * - cac_done: Channel Preference Report, CAC Completion Report TLV;
 * - chan_pref: Channel Preference Report, Channel Preference TLV of the
 *   radio;
 * and @p shape full (control) or short (empty, or a count of 255 with one
 * entry for cac_done and chan_pref).
 *
 * The controller must not read past the CMDU, stay up and still serve a
 * new agent. Target reached (D-10): the handler of the CMDU logged its
 * entry.
 */
#define TE_TEST_NAME "cmdu/short_tlvs"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapc_ts.h"

#define TLV_EOM             0x00
#define TLV_BTM_REPORT      0x9c
#define TLV_UNASSOC_RESP    0x98
#define TLV_CHAN_PREF       0x8b
#define TLV_CAC_DONE        0xaf
#define TLV_TUNNEL_SRC      0xc0
#define TLV_TUNNEL_TYPE     0xc1
#define TLV_TUNNELED        0xc2

int
main(int argc, char **argv)
{
    static const uint8_t sta[6] = { 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x99 };
    const char     *build;
    const char     *san;
    const char     *report;
    const char     *shape;
    bool            full;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    te_dbuf         t = TE_DBUF_INIT(0);
    te_dbuf         v = TE_DBUF_INIT(0);
    uint8_t         peer[6];
    uint8_t         radio[6];
    uint16_t        mtype;
    const char     *handler;
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(report);
    TEST_GET_STRING_PARAM(shape);
    full = strcmp(shape, "full") == 0;

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node and a radio for a new Profile-3 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");
    memcpy(radio, peer, 6);
    radio[4] = 0x01;
    mapc_ts_oper_channel(&fr, ctx.al_mac, peer, radio, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    mapc_ts_frames_free(&fr);
    if (!mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                           "handle_oper_channel_report", 5000))
        TEST_VERDICT("the controller did not handle the Operating Channel "
                     "Report that makes the radio");

    TEST_STEP("Send the CMDU of %s with a %s TLV", report, shape);
    if (strcmp(report, "btm") == 0)
    {
        /* BSSID, STA MAC, status */
        if (full)
        {
            te_dbuf_append(&v, radio, 6);
            te_dbuf_append(&v, sta, 6);
            te_dbuf_append(&v, "\0", 1);
        }
        mapc_ts_tlv(&t, TLV_BTM_REPORT, v.ptr, v.len);
        mtype = 0x8015;
        handler = "handle_sta_steer_btm_report";
    }
    else if (strcmp(report, "tunneled") == 0)
    {
        mapc_ts_tlv(&t, TLV_TUNNEL_SRC, sta, full ? 6 : 0);
        mapc_ts_tlv(&t, TLV_TUNNEL_TYPE, "\0", 1);
        mapc_ts_tlv(&t, TLV_TUNNELED, "ab", 2);
        mtype = 0x8026;
        handler = "handle_tunneled_message";
    }
    else if (strcmp(report, "unassoc") == 0)
    {
        /* op class 81, no station */
        mapc_ts_tlv(&t, TLV_UNASSOC_RESP, "\x51\x00", full ? 2 : 0);
        mtype = 0x8010;
        handler = "handle_unassoc_sta_link_metrics_response";
    }
    else if (strcmp(report, "cac_done") == 0)
    {
        /* radios, then radio, op class 115, channel 36, status, no pairs */
        te_dbuf_append(&v, full ? "\x01" : "\xff", 1);
        te_dbuf_append(&v, radio, 6);
        te_dbuf_append(&v, "\x73\x24\x00\x00", 4);
        mapc_ts_tlv(&t, TLV_CAC_DONE, v.ptr, v.len);
        mtype = 0x8005;
        handler = "handle_channel_pref_report";
    }
    else if (strcmp(report, "chan_pref") == 0)
    {
        /* radio, op classes, then op class 81, no channel, preference */
        te_dbuf_append(&v, radio, 6);
        te_dbuf_append(&v, full ? "\x01" : "\xff", 1);
        te_dbuf_append(&v, "\x51\x00\xf0", 3);
        mapc_ts_tlv(&t, TLV_CHAN_PREF, v.ptr, v.len);
        mtype = 0x8005;
        handler = "handle_channel_pref_report";
    }
    else
    {
        TEST_FAIL("unknown report '%s'", report);
    }
    mapc_ts_tlv(&t, TLV_EOM, NULL, 0);
    mapc_ts_cmdu(&fr, ctx.al_mac, peer, mtype, ctx.mid++, false, &t);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER, handler, 5000);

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
