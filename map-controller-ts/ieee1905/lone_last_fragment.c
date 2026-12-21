/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief A last fragment whose first fragment never came
 *
 * i1905_recv_1905() of ieee1905d puts a last fragment with a fragment id
 * above 0 in the fragment queue and then reassembles the CMDU from the
 * queue. cmdufrag_queue_enqueue() frees the fragment when the first
 * fragment of the CMDU is missing, and the caller goes on with it
 * (findings F-6). The test makes ieee1905d learn a neighbour with a
 * Topology Discovery and sends one Topology Query frame with the last
 * fragment flag and fragment id @p fid:
 * - 0: a whole CMDU in one frame (control);
 * - 1 and 5: a last fragment with no fragment 0 before it.
 *
 * ieee1905d must drop the fragment, stay up and still serve a new agent.
 * Target reached (D-10): ieee1905d logged that the first fragment is
 * missing; the control has no fragment to miss.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "ieee1905/lone_last_fragment"

#include "te_config.h"
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapc_ts.h"

/* Topology Query, Last Fragment Indicator */
#define MT_TOPO_QUERY   0x0002
#define F_LAST          0x80

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    unsigned int    fid;
    mapc_ts_ctx     ctx = { .factory = NULL };
    mapc_ts_frames  fr = MAPC_TS_FRAMES_INIT;
    te_dbuf         body = TE_DBUF_INIT(0);
    uint8_t         peer[6];
    bool            reached;
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);
    TEST_GET_UINT_PARAM(fid);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the DUT did not start");

    TEST_STEP("Make ieee1905d learn a neighbour");
    mapc_ts_new_peer(&ctx, peer);
    mapc_ts_topo_disc(&fr, peer, ctx.mid++);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    mapc_ts_frames_free(&fr);
    te_motivated_msleep(500, "let ieee1905d learn the neighbour");

    TEST_STEP("Send a Topology Query frame with fragment id %u, last", fid);
    mapc_ts_tlv(&body, 0x01, peer, 6);
    mapc_ts_tlv(&body, 0x00, NULL, 0);
    mapc_ts_raw(&fr, ctx.al_mac, peer, MT_TOPO_QUERY, ctx.mid++,
                (uint8_t)fid, F_LAST, body.ptr, body.len);
    CHECK_RC(mapc_ts_send(&ctx, &fr, 0));
    reached = fid == 0 ||
              mapc_ts_wait_line(&ctx.d, MAPC_TS_L_FRAG_MISS, 5000);

    TEST_STEP("Check the DUT");
    if (mapc_ts_judge(&ctx, reached, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    te_dbuf_free(&body);
    mapc_ts_frames_free(&fr);
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
