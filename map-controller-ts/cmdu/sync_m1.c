/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Sync config M1 whose Public Key attribute is longer than the M1
 *
 * The controller, built with CONTROLLER_SYNC_DYNAMIC_CNTLR_CONFIG as the
 * CI builds it, passes the data of a Higher Layer Data CMDU of protocol
 * 0xac to build_sync_config_response() of ieee1905. That function walks
 * the M1 attributes by their declared lengths (findings F-11). The test
 * makes a node for a new agent, then sends an M1 whose Public Key
 * attribute declares @p pub_len bytes:
 * - 192: the attribute holds 192 bytes. The controller answers with its
 *   configuration, and the same function prints that configuration with
 *   %s though it has no NUL (findings F-14);
 * - 65535: the attribute holds 8 bytes.
 *
 * The controller must not read past the M1 or the configuration, must not
 * write a network key of its configuration to its log, stay up and still
 * serve a new agent. Target reached (D-10): handle_hld_message() logged
 * its entry.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/sync_m1"

#include "te_config.h"
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    unsigned int    pub_len;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    uint8_t         peer[6];
    bool            reached;
    mapc_ts_seen    key_log;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(pub_len);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-3 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");

    TEST_STEP("Send a sync config M1 whose Public Key declares %u bytes",
              pub_len);
    mapc_ts_sync_m1(&fr, ctx.al_mac, peer, pub_len,
                    pub_len > 192 ? 8 : pub_len, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_hld_message", 5000);
    mapc_ts_seen_read(&ctx.c, MAPC_TS_L_KEY_LOG, 2000, &key_log);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (key_log.n > 0)
        TEST_VERDICT("the controller wrote a network key of its "
                     "configuration to its log");
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
