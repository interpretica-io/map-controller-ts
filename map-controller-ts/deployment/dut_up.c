/* Copyright (C) 2026 Interpretica Unipessoal Lda
 * SPDX-License-Identifier: Apache-2.0 */
/** @file
 * @brief Deployment: the DUT comes up as the init scripts start it
 *
 * A fresh container of the build on the DUT network: ubusd first, then
 * ieee1905d with the map and topology extensions on the LAN interface of
 * its UCI configuration, then mapcontroller, which registers with the map
 * extension over ubus. The controller must register, and the three
 * processes must still run with no sanitizer report a few seconds later.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 */
#define TE_TEST_NAME "deployment/dut_up"

#include "te_config.h"
#include "te_sleep.h"
#include "tapi_test.h"
#include "mapc_ts.h"

int
main(int argc, char **argv)
{
    const char     *build;
    const char     *san;
    mapc_ts_ctx     ctx = { .factory = NULL };
    char            verdict[300];

    TEST_START;
    TEST_GET_STRING_PARAM(build);
    TEST_GET_STRING_PARAM(san);

    CHECK_RC(mapc_ts_ctx_init(&ctx, build, san));

    TEST_STEP("Start ubusd, ieee1905d and mapcontroller");
    if (mapc_ts_dut_start(&ctx) != 0)
        TEST_VERDICT("the controller did not register with ieee1905d");

    TEST_STEP("Check that the processes still run");
    if (!mapc_ts_proc_alive(&ctx.u))
        TEST_VERDICT("ubusd stopped after the start");
    if (mapc_ts_judge(&ctx, true, verdict, sizeof(verdict)))
        TEST_VERDICT("%s", verdict);
    TEST_SUCCESS;

cleanup:
    mapc_ts_ctx_fini(&ctx);
    TEST_END;
}
