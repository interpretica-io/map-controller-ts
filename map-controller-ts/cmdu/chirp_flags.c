/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief DPP Chirp Notification whose chirp the controller skips
 *
 * handle_dpp_chirp_notification() skips a chirp without an enrollee MAC
 * address or without a valid hash, and the skip paths do not move to the
 * next chirp (findings F-12). It also passes the hash length of the chirp
 * to libdpp with no check against the TLV. In this build that length
 * reads nothing: the empty bufprintf() of libieee1905 takes the place of
 * the one of libdpp, and libdpp compares 32 bytes of the hash only with a
 * known bootstrap entry (security-ideas I-14). ieee1905 does not check
 * the CMDU. The test
 * makes a node for a new agent, then sends a Chirp Notification with one
 * chirp of @p chirp:
 * - mac_hash: an enrollee MAC address and a valid hash (control);
 * - none: no MAC address, no valid hash;
 * - mac_only: a MAC address, no valid hash;
 * - long_hash: a MAC address and a valid hash that declares 255 bytes and
 *   holds 2 (regression guard).
 *
 * The controller must not read past the chirp, stay up and still serve a new
 * agent. Target reached (D-10): handle_dpp_chirp_notification() logged
 * its entry.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "cmdu/chirp_flags"

#include "te_config.h"
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    const char     *chirp;
    uint8_t         flags;
    uint8_t         hash_len = 2;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_STRING_PARAM(chirp);

    if (strcmp(chirp, "mac_hash") == 0)
        flags = 0xc0;
    else if (strcmp(chirp, "none") == 0)
        flags = 0x00;
    else if (strcmp(chirp, "mac_only") == 0)
        flags = 0x80;
    else if (strcmp(chirp, "long_hash") == 0)
    {
        flags = 0xc0;
        hash_len = 255;
    }
    else
        TEST_FAIL("unknown chirp '%s'", chirp);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make a node for a new Profile-3 agent");
    mapc_ts_new_peer(&ctx, peer);
    if (mapc_ts_hello(&ctx, peer, 3) != 0)
        TEST_VERDICT("the controller made no node for the agent");

    TEST_STEP("Send a Chirp Notification with one chirp of flags 0x%02x "
              "and a hash that declares %u bytes", flags, hash_len);
    mapc_ts_chirp(&fr, ctx.al_mac, peer, flags, hash_len, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = mapc_ts_wait_text(&ctx.c, MAPC_TS_L_ENTER,
                                "handle_dpp_chirp_notification", 5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
