/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Many first fragments that never get their last fragment
 *
 * ieee1905d keeps each fragment that is not the last one for three seconds
 * in a buffer of about 1.5 KiB, and its receive queue has no limit
 * (findings F-18). The test sends @p n first fragments with new message
 * ids, as fast as the attacker agent can, and reads the resident memory of
 * ieee1905d before and after:
 * - 100: about 160 KiB of fragments (control);
 * - 10000: about 15 MiB of fragments.
 *
 * ieee1905d must not grow by more than 8 MiB, stay up and still serve a
 * new agent. Target reached (D-10): ieee1905d logged that a fragment waits
 * for reassembly.
 */
#define TE_TEST_NAME "ieee1905/frag_flood"

#include "te_config.h"
#include <string.h>
#include "tapi_test.h"
#include "mapc_ts.h"

/** Frames per RPC */
#define BATCH       500
/** Gap between two frames, us: the receive buffer of ieee1905d keeps up */
#define GAP_US      50
/** Most growth of ieee1905d, KiB */
#define MAX_GROW_KB (8 * 1024)

int
main(int argc, char **argv)
{
    static const uint8_t body[1400];
    const char     *build;
    const char     *san;
    unsigned int    n;
    unsigned int    i;
    unsigned int    before;
    unsigned int    after;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    uint8_t         peer[6];
    bool            reached;
    mapc_ts_seen    enq;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(n);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Read the resident memory of ieee1905d");
    CHECK_RC(mapc_ts_rss_kb(&ctx, "ieee1905d", &before));
    RING("ieee1905d resident memory before: %u KiB", before);

    TEST_STEP("Send %u first fragments of new message ids", n);
    mapc_ts_new_peer(&ctx, peer);
    for (i = 0; i < n; i++)
    {
        mapc_ts_raw(&fr, ctx.al_mac, peer, MAPC_TS_MT_TOPO_RESP,
                    (uint16_t)(0x4000 + i), 0, 0, body, sizeof(body));
        if (fr.n == BATCH || i + 1 == n)
        {
            CHECK_RC(mapc_ts_send(&ctx, &fr, GAP_US));
            mapc_ts_frames_free(&fr);
        }
    }

    TEST_STEP("Read the resident memory of ieee1905d again");
    CHECK_RC(mapc_ts_rss_kb(&ctx, "ieee1905d", &after));
    mapc_ts_seen_read(&ctx.d, MAPC_TS_L_FRAG_ENQ, 1000, &enq);
    reached = enq.n > 0;
    RING("ieee1905d queued %u fragments", (unsigned int)enq.n);
    RING("ieee1905d resident memory after %u fragments: %u KiB (%+d KiB)",
         n, after, (int)after - (int)before);

    TEST_STEP("Check the DUT");
    te_motivated_msleep(4000, "let the fragments age out");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    if (after > before && after - before > MAX_GROW_KB)
        TEST_VERDICT("ieee1905d holds memory for each pending fragment "
                     "without a limit");
    TEST_SUCCESS;

cleanup:
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
