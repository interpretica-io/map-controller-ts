/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: onboarding of an agent, the typical use
 *
 * An agent starts: a Topology Discovery makes ieee1905d learn it, an
 * AP-Autoconfiguration Search makes the controller add it as a node, and
 * an M1 makes the controller start the M2. The test checks each step by
 * its line: the node, the entry of handle_ap_autoconfig_wsc(), and no
 * refused attribute. The M2 itself needs the key of a real enrollee, so
 * "Error building m2" is the expected end for the zero public key of the
 * test. The DUT must still serve a second agent after the first.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/smoke"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    mapc_ts_m1      m1 = MAPC_TS_M1_VALID;
    mapc_ts_seen    m2;
    uint8_t         peer[6];
    uint8_t         ruid[6];
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("A Profile-3 agent says hello");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");

    TEST_STEP("The agent sends a valid M1");
    memcpy(ruid, peer, 6);
    ruid[4] = 0x01;
    mapc_ts_m1_build(&fr, ctx.al_mac, peer, ruid, &m1, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_ap_autoconfig_wsc", 5000);
    mapc_ts_seen_read(&ctx.c, MAPC_TS_L_M2_FAIL, 2000, &m2);
    RING("M2: %s", m2.n > 0 ? m2.first : "no failure line");

    TEST_STEP("Check the DUT and a second agent");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (m2.n > 0 && strstr(m2.first, "Error getting") != NULL)
        TEST_VERDICT("the controller refused an attribute of a valid M1");
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
