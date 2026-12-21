/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A Higher Layer Data TLV without its protocol byte
 *
 * handle_hld_message() takes the length of the data as the length of the
 * Higher Layer Data TLV minus 1 for the protocol byte, and passes it to
 * btostr() of libeasy, which counts with a size_t. The TLV policy of
 * ieee1905 sets no minimum length (findings F-9). The test makes a node
 * for a new agent, then sends a Higher Layer Data CMDU whose TLV is
 * @p len bytes long:
 * - 3: a protocol byte and 2 bytes of data (control);
 * - 1: a protocol byte, no data;
 * - 0: nothing, not even the protocol byte.
 *
 * The controller must refuse a TLV without a protocol byte, stay up and
 * still serve a new agent. Target reached (D-10): handle_hld_message()
 * logged its entry.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/hld_empty"

#include "te_config.h"
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    unsigned int    len;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    mapc_ts_seen    shortr;
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(len);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-3 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");

    TEST_STEP("Send a Higher Layer Data TLV of %u bytes", len);
    mapc_ts_hld(&fr, ctx.al_mac, peer, len, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_hld_message", 5000);
    mapc_ts_seen_read(&ctx.c, MAPC_TS_L_HLD_SHORT, 1000, &shortr);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (len == 0 && shortr.n == 0)
        TEST_VERDICT("the controller took a Higher Layer Data TLV without "
                     "a protocol byte");
    if (len > 0 && shortr.n > 0)
        TEST_VERDICT("the controller refused a Higher Layer Data TLV with a "
                     "protocol byte");
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
