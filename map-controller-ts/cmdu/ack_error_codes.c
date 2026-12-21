/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A 1905 ACK with more Error Code TLVs than the parser holds
 *
 * cmdu_parse_tlvs() of ieee1905 sorts the TLVs of a CMDU into tv[][],
 * TLV_MAXNUM (128) slots per type, on the stack of its caller. It counts
 * the TLVs of one type without a bound (findings F-3). The controller
 * parses every 1905 ACK it gets in handle_1905_ack(). The test makes a
 * node for a new agent and sends a 1905 ACK with @p n Error Code TLVs:
 * - 2 valid TLVs (control);
 * - 128 empty TLVs: every slot used;
 * - 129 empty TLVs: one more than the slots;
 * - 450 empty TLVs: far more, in one frame.
 *
 * The controller must refuse an ACK with more TLVs than the slots, stay up
 * and still serve a new agent. Target reached (D-10): handle_1905_ack()
 * logged its entry.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/ack_error_codes"

#include "te_config.h"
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
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(n);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-3 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");

    TEST_STEP("Send a 1905 ACK with %u Error Code TLVs", n);
    mapc_ts_ack(&fr, ctx.al_mac, peer, n, n > 2, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER, "handle_1905_ack",
                                5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
