/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Agent reports whose counts claim more entries than the TLV holds
 *
 * ieee1905 has no CMDU validator for four agent reports, and their TLV
 * policies set no length (findings F-8). The handlers of the controller
 * walk each TLV with the counts it declares. The test makes a node for a
 * new agent with one station, then sends the report @p report whose TLV
 * holds one entry and declares @p count entries:
 * - 1: the count matches the TLV (control);
 * - 255: the count claims 254 entries past the TLV.
 *
 * The controller must not read past the TLV, stay up and still serve a
 * new agent. Target reached (D-10): the handler of the report logged its
 * entry.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/report_walks"

#include "te_config.h"
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    static const uint8_t bssid[6] = { 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x20 };
    static const uint8_t sta[6] = { 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x99 };
    const char     *build;
    const char     *san;
    const char     *report;
    unsigned int    count;
    int             rpt;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(report);
    TEST_GET_UINT_PARAM(count);

    rpt = mapc_ts_rpt_parse(report);
    if (rpt < 0)
        TEST_FAIL("unknown report '%s'", report);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-3 agent with one station");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");
    mapc_ts_topo_resp(&fr, ctx.al_mac, peer, MAPC_TS_TOPO_VALID, bssid, sta,
                      ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    mapc_ts_frames_free(&fr);
    if (!mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                           "handle_topology_response", 5000))
        TEST_VERDICT("the controller did not handle the Topology Response "
                     "with the station");
    te_motivated_msleep(1000, "let the controller add the station");

    TEST_STEP("Send a %s report that declares %u entries and holds one",
              report, count);
    mapc_ts_report(&fr, ctx.al_mac, peer, rpt, sta, count, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                mapc_ts_rpt_handler(rpt), 5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
