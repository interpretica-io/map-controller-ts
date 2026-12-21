/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Channel Scan Reports that add_scanres_element() refuses
 *
 * add_scanres_element() frees a scan result when a neighbour has a
 * bandwidth string longer than 6 bytes, and it leaves num_scanresult of
 * the radio as it was (findings F-10). The controller keeps 4 scan
 * results per radio and frees the oldest one when the count is 4. The
 * test makes a radio of a new agent, then sends 6 Channel Scan Reports
 * with 6 timestamps whose neighbour has a bandwidth string of @p bw_len
 * bytes:
 * - 2: the controller stores each scan result (control);
 * - 7: the controller refuses each scan result.
 *
 * The controller must not free a scan result that is not on the list,
 * stay up and still serve a new agent. Target reached (D-10):
 * handle_channel_scan_report() logged its entry.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/scan_report_count"

#include "te_config.h"
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapc_ts.h"

#define N_REPORTS   6

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    unsigned int    bw_len;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    uint8_t         peer[6];
    uint8_t         radio[6];
    char            tsp[32];
    bool            reached;
    char            verdict[300];
    int             i;

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(bw_len);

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

    TEST_STEP("Send %d Channel Scan Reports whose neighbour has a "
              "bandwidth string of %u bytes", N_REPORTS, bw_len);
    for (i = 0; i < N_REPORTS; i++)
    {
        te_snprintf(tsp, sizeof(tsp), "2026-12-21T10:00:0%dZ", i);
        mapc_ts_scan_report(&fr, ctx.al_mac, peer, radio, tsp, bw_len,
                            ctx.mid++);
    }
    CHECK_RC(mapc_ts_send(&ctx, &fr, 300000));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_channel_scan_report", 5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
