/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A Channel Scan Capability TLV with more op classes than the copy
 *
 * cntlr_parse_radio_scan_caps() copies the Channel Scan Capabilities TLV
 * of an AP Capability Report into a local struct that holds 64 op classes
 * of 64 channels. The TLV declares up to 255 of each, and the validator
 * checks only that the counts match the length (findings F-5). The test
 * makes a node for a new Profile-2 agent and sends an AP Capability Report
 * whose Channel Scan Capability TLV holds @p n op classes:
 * - 1 (control);
 * - 64: every op class of the struct used;
 * - 65: one more than the struct holds;
 * - 255: the most the TLV can declare.
 *
 * The controller must keep what fits, stay up and still serve a new agent.
 * Target reached (D-10): handle_ap_caps_report() logged its entry.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/scan_caps"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    unsigned int    n;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    mapc_ts_apcap   cap = { .r2_set = true };
    uint8_t         peer[6];
    uint8_t         ruid[6];
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(n);
    cap.scan_opclasses = n;

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-2 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 2) != 0)
        TEST_VERDICT("the controller made no node for the agent");

    TEST_STEP("Send an AP Capability Report with %u scan op classes", n);
    memcpy(ruid, peer, 6);
    ruid[4] = 0x01;
    mapc_ts_ap_cap_rpt(&fr, ctx.al_mac, peer, ruid, &cap, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_ap_caps_report", 5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
