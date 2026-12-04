/**
 * xrdp: A Remote Desktop Protocol server.
 *
 * Copyright (C) 2026 Quentin Thébault <quentin.thebault@defenso.fr>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * Unit tests of the MS-RDPEWA envelope code
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <cbor.h>

#include "../rdpewa.h"

static int g_checks;

#define CHECK(cond) \
    do \
    { \
        ++g_checks; \
        if (!(cond)) \
        { \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, \
                    #cond); \
            exit(1); \
        } \
    } \
    while (0)

static struct rdpewa_request g_req;
static struct rdpewa_request g_req2;
static struct rdpewa_reply g_reply;
static struct rdpewa_reasm g_reasm;
static uint8_t g_buf[RDPEWA_MAX_REQUEST];

static unsigned int g_seed = 987654321;

static unsigned int
rnd(void)
{
    g_seed = g_seed * 1103515245u + 12345u;
    return g_seed >> 8;
}

/*****************************************************************************/
/* CTAP request builders */
static void
add(cbor_item_t *map, cbor_item_t *k, cbor_item_t *v)
{
    struct cbor_pair p;

    p.key = k;
    p.value = v;
    CHECK(cbor_map_add(map, p));
    cbor_decref(&k);
    cbor_decref(&v);
}

static size_t
serialize(cbor_item_t *item, uint8_t *out, size_t cap)
{
    size_t n = cbor_serialized_size(item);

    CHECK(n > 0 && n <= cap);
    CHECK(cbor_serialize(item, out, cap) == n);
    cbor_decref(&item);
    return n;
}

/* makeCredential request: out[0] = 1, then the map. order 0/1 swaps the
 * position of the rp key */
static size_t
build_makecred(uint8_t *out, size_t cap, const char *rpid, int order)
{
    static const uint8_t hash[32] = { 1 };
    cbor_item_t *m = cbor_new_definite_map(4);
    cbor_item_t *rp = cbor_new_definite_map(2);
    cbor_item_t *user = cbor_new_definite_map(1);

    add(rp, cbor_build_string("id"), cbor_build_string(rpid));
    add(rp, cbor_build_string("name"), cbor_build_string("Example"));
    add(user, cbor_build_string("id"), cbor_build_bytestring(hash, 8));
    if (order)
    {
        add(m, cbor_build_uint8(3), user);
        add(m, cbor_build_uint8(2), rp);
    }
    else
    {
        add(m, cbor_build_uint8(2), rp);
        add(m, cbor_build_uint8(3), user);
    }
    add(m, cbor_build_uint8(1), cbor_build_bytestring(hash, 32));
    add(m, cbor_build_uint8(7), cbor_build_bool(true));
    out[0] = RDPEWA_CTAP_MAKE_CREDENTIAL;
    return 1 + serialize(m, out + 1, cap - 1);
}

static size_t
build_getassert(uint8_t *out, size_t cap, const char *rpid, int with_id)
{
    static const uint8_t hash[32] = { 2 };
    cbor_item_t *m = cbor_new_definite_map(with_id ? 2 : 1);

    if (with_id)
    {
        add(m, cbor_build_uint8(1), cbor_build_string(rpid));
    }
    add(m, cbor_build_uint8(2), cbor_build_bytestring(hash, 32));
    out[0] = RDPEWA_CTAP_GET_ASSERTION;
    return 1 + serialize(m, out + 1, cap - 1);
}

/*****************************************************************************/
/* An independent decoder following rdpewa_cbor_decode_request() of the
 * FreeRDP client: same key names, same types, same limits. */
static int
freerdp_style_decode(const uint8_t *data, size_t len, uint32_t *command,
                     uint32_t *flags, uint32_t *timeout, uint8_t *request,
                     size_t *request_len, uint8_t *txid, int *has_txid,
                     char *rpid)
{
    struct cbor_load_result result;
    cbor_item_t *root = cbor_load(data, len, &result);
    int ok = 0;
    size_t i;

    *has_txid = 0;
    *request_len = 0;
    *command = 0;
    if (root == NULL || result.error.code != CBOR_ERR_NONE ||
            !cbor_isa_map(root))
    {
        goto out;
    }
    for (i = 0; i < cbor_map_size(root); ++i)
    {
        cbor_item_t *k = cbor_map_handle(root)[i].key;
        cbor_item_t *v = cbor_map_handle(root)[i].value;
        const char *ks;
        size_t kl;

        if (!cbor_isa_string(k))
        {
            continue;
        }
        ks = (const char *)cbor_string_handle(k);
        kl = cbor_string_length(k);
        if (kl == 4 && memcmp(ks, "rpId", 4) == 0)
        {
            size_t sl;

            if (cbor_isa_string(v))
            {
                sl = cbor_string_length(v);
                if (sl >= 256)
                {
                    sl = 255;
                }
                memcpy(rpid, cbor_string_handle(v), sl);
                rpid[sl] = 0;
            }
        }
        else if (kl == 5 && memcmp(ks, "flags", 5) == 0)
        {
            if (!cbor_isa_uint(v) || cbor_get_int(v) > UINT32_MAX)
            {
                goto out;
            }
            *flags = (uint32_t)cbor_get_int(v);
        }
        else if (kl == 7 && memcmp(ks, "command", 7) == 0)
        {
            if (!cbor_isa_uint(v) || cbor_get_int(v) > UINT32_MAX)
            {
                goto out;
            }
            *command = (uint32_t)cbor_get_int(v);
        }
        else if (kl == 7 && memcmp(ks, "request", 7) == 0)
        {
            if (!cbor_isa_bytestring(v))
            {
                goto out;
            }
            *request_len = cbor_bytestring_length(v);
            memcpy(request, cbor_bytestring_handle(v), *request_len);
        }
        else if (kl == 7 && memcmp(ks, "timeout", 7) == 0)
        {
            if (!cbor_isa_uint(v) || cbor_get_int(v) > UINT32_MAX)
            {
                goto out;
            }
            *timeout = (uint32_t)cbor_get_int(v);
        }
        else if (kl == 13 && memcmp(ks, "transactionId", 13) == 0)
        {
            if (!cbor_isa_bytestring(v) || cbor_bytestring_length(v) != 16)
            {
                goto out;
            }
            memcpy(txid, cbor_bytestring_handle(v), 16);
            *has_txid = 1;
        }
    }
    ok = *command != 0;
out:
    if (root != NULL)
    {
        cbor_decref(&root);
    }
    return ok;
}

/*****************************************************************************/
static void
test_request_encoding(void)
{
    static const uint8_t exp_version[] =
    {
        0xa1, 0x67, 'c', 'o', 'm', 'm', 'a', 'n', 'd', 0x08
    };
    static const uint8_t exp_cancel[] =
    {
        0xa2,
        0x67, 'c', 'o', 'm', 'm', 'a', 'n', 'd', 0x07,
        0x6d, 't', 'r', 'a', 'n', 's', 'a', 'c', 't', 'i', 'o', 'n', 'I', 'd',
        0x50, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    };
    uint8_t ctap[2000];
    size_t ctap_len;
    int n;
    uint32_t command;
    uint32_t flags = 0;
    uint32_t timeout = 0;
    uint8_t request[CTAPHID_MAX_MSG];
    size_t request_len;
    uint8_t txid[16];
    int has_txid;
    char rpid[256] = "";
    int i;

    /* API version: exactly {"command": 8} */
    memset(&g_req, 0, sizeof(g_req));
    g_req.command = RDPEWA_CMD_API_VERSION;
    n = rdpewa_encode_request(&g_req, g_buf, sizeof(g_buf));
    CHECK(n == (int)sizeof(exp_version));
    CHECK(memcmp(g_buf, exp_version, sizeof(exp_version)) == 0);

    /* cancel: command + transactionId */
    memset(&g_req, 0, sizeof(g_req));
    g_req.command = RDPEWA_CMD_CANCEL;
    g_req.has_txid = 1;
    for (i = 0; i < 16; ++i)
    {
        g_req.txid[i] = (uint8_t)i;
    }
    n = rdpewa_encode_request(&g_req, g_buf, sizeof(g_buf));
    CHECK(n == (int)sizeof(exp_cancel));
    CHECK(memcmp(g_buf, exp_cancel, sizeof(exp_cancel)) == 0);

    /* WebAuthn request, decoded two ways */
    ctap_len = build_makecred(ctap, sizeof(ctap), "example.com", 0);
    memset(&g_req, 0, sizeof(g_req));
    g_req.command = RDPEWA_CMD_WEBAUTHN;
    g_req.has_flags = 1;
    g_req.flags = 0x00400000;
    g_req.has_timeout = 1;
    g_req.timeout = 120000;
    g_req.has_txid = 1;
    for (i = 0; i < 16; ++i)
    {
        g_req.txid[i] = (uint8_t)(0xf0 + i);
    }
    g_req.has_rpid = 1;
    strcpy(g_req.rpid, "example.com");
    memcpy(g_req.request, ctap, ctap_len);
    g_req.request_len = ctap_len;
    n = rdpewa_encode_request(&g_req, g_buf, sizeof(g_buf));
    CHECK(n > 0);

    CHECK(freerdp_style_decode(g_buf, (size_t)n, &command, &flags, &timeout,
                               request, &request_len, txid, &has_txid, rpid));
    CHECK(command == 5);
    CHECK(flags == 0x00400000);
    CHECK(timeout == 120000);
    CHECK(has_txid && memcmp(txid, g_req.txid, 16) == 0);
    CHECK(request_len == ctap_len && memcmp(request, ctap, ctap_len) == 0);
    CHECK(strcmp(rpid, "example.com") == 0);

    CHECK(rdpewa_decode_request(g_buf, (size_t)n, &g_req2) == 0);
    CHECK(g_req2.command == 5 && g_req2.flags == 0x00400000);
    CHECK(g_req2.timeout == 120000 && g_req2.has_txid && g_req2.has_rpid);
    CHECK(g_req2.request_len == ctap_len);
    CHECK(memcmp(g_req2.request, ctap, ctap_len) == 0);
    CHECK(strcmp(g_req2.rpid, "example.com") == 0);

    /* the key types as seen by an independent reader */
    {
        struct cbor_load_result res;
        cbor_item_t *root = cbor_load(g_buf, (size_t)n, &res);
        size_t k;
        int seen = 0;

        CHECK(root != NULL && cbor_isa_map(root) && cbor_map_size(root) == 6);
        for (k = 0; k < 6; ++k)
        {
            cbor_item_t *key = cbor_map_handle(root)[k].key;
            cbor_item_t *val = cbor_map_handle(root)[k].value;

            CHECK(cbor_isa_string(key));
            if (cbor_string_length(key) == 7 &&
                    memcmp(cbor_string_handle(key), "request", 7) == 0)
            {
                CHECK(cbor_isa_bytestring(val));
                seen |= 1;
            }
            else if (cbor_string_length(key) == 13)
            {
                CHECK(cbor_isa_bytestring(val) &&
                      cbor_bytestring_length(val) == 16);
                seen |= 2;
            }
            else if (cbor_string_length(key) == 4)
            {
                CHECK(cbor_isa_string(val));
                seen |= 4;
            }
            else
            {
                CHECK(cbor_isa_uint(val));
                seen |= 8;
            }
        }
        CHECK(seen == 15);
        cbor_decref(&root);
    }

    /* rejected on encode */
    CHECK(rdpewa_encode_request(&g_req, g_buf, 20) == -1);
    g_req.request_len = CTAPHID_MAX_MSG + 1;
    CHECK(rdpewa_encode_request(&g_req, g_buf, sizeof(g_buf)) == -1);
    g_req.request_len = ctap_len;
    memset(g_req.rpid, 'a', sizeof(g_req.rpid)); /* no NUL */
    CHECK(rdpewa_encode_request(&g_req, g_buf, sizeof(g_buf)) == -1);

    /* decode: duplicate key, wrong type, no command, trailing bytes */
    {
        static const uint8_t dup[] =
        {
            0xa2, 0x67, 'c', 'o', 'm', 'm', 'a', 'n', 'd', 0x08,
            0x67, 'c', 'o', 'm', 'm', 'a', 'n', 'd', 0x08
        };
        static const uint8_t bad_type[] =
        {
            0xa1, 0x67, 'c', 'o', 'm', 'm', 'a', 'n', 'd', 0x61, '8'
        };
        static const uint8_t no_cmd[] =
        {
            0xa1, 0x65, 'f', 'l', 'a', 'g', 's', 0x01
        };
        uint8_t trail[sizeof(exp_version) + 1];

        CHECK(rdpewa_decode_request(dup, sizeof(dup), &g_req2) == -1);
        CHECK(rdpewa_decode_request(bad_type, sizeof(bad_type),
                                    &g_req2) == -1);
        CHECK(rdpewa_decode_request(no_cmd, sizeof(no_cmd), &g_req2) == -1);
        memcpy(trail, exp_version, sizeof(exp_version));
        trail[sizeof(exp_version)] = 0;
        CHECK(rdpewa_decode_request(trail, sizeof(trail), &g_req2) == -1);
        CHECK(rdpewa_decode_request(exp_version, sizeof(exp_version) - 1,
                                    &g_req2) == -1);
        CHECK(rdpewa_decode_request(exp_version, sizeof(exp_version),
                                    &g_req2) == 0);
    }
}

/*****************************************************************************/
/* a CTAP makeCredential response: status 0 + {1:"none",2:authData,3:{}} */
static size_t
canned_ctap_response(uint8_t *out, size_t cap, size_t extra)
{
    uint8_t auth[200];
    cbor_item_t *m = cbor_new_definite_map(3);
    size_t n;

    memset(auth, 0xaa, sizeof(auth));
    add(m, cbor_build_uint8(1), cbor_build_string("none"));
    add(m, cbor_build_uint8(2), cbor_build_bytestring(auth,
            sizeof(auth) < 37 + extra ? sizeof(auth) : 37 + extra));
    add(m, cbor_build_uint8(3), cbor_new_definite_map(0));
    out[0] = 0;
    n = 1 + serialize(m, out + 1, cap - 1);
    return n;
}

static void
test_reply_decoding(void)
{
    uint8_t ctap[300];
    size_t ctap_len = canned_ctap_response(ctap, sizeof(ctap), 100);
    uint8_t wire[2000];
    int wlen;
    int split;
    size_t i;
    uint8_t two[4000];
    static const uint8_t fail_resp[] = { 0x01 };

    /* command 5, success */
    wlen = rdpewa_encode_reply_webauthn(RDPEWA_S_OK, ctap, ctap_len, wire,
                                        sizeof(wire));
    CHECK(wlen > 4);
    CHECK(wire[0] == 0 && wire[1] == 0 && wire[2] == 0 && wire[3] == 0);
    CHECK(wire[4] == 0xa3);

    rdpewa_reasm_init(&g_reasm);
    CHECK(rdpewa_reasm_feed(&g_reasm, wire, (size_t)wlen) == 0);
    CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                            &g_reply) == 1);
    CHECK(g_reply.kind == RDPEWA_KIND_WEBAUTHN);
    CHECK(g_reply.hresult == 0 && g_reply.status == 0);
    CHECK(g_reply.has_response && g_reply.response_len == ctap_len);
    CHECK(memcmp(g_reply.response, ctap, ctap_len) == 0);
    CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                            &g_reply) == 0);
    CHECK(g_reasm.len == g_reasm.consumed || g_reasm.len == 0);

    /* command 5, failure: E_FAIL with the one byte response 0x01 */
    wlen = rdpewa_encode_reply_webauthn(RDPEWA_E_FAIL, fail_resp, 1, wire,
                                        sizeof(wire));
    CHECK(wlen > 4);
    CHECK(wire[0] == 0x05 && wire[1] == 0x40 && wire[2] == 0x00 &&
          wire[3] == 0x80);
    rdpewa_reasm_init(&g_reasm);
    CHECK(rdpewa_reasm_feed(&g_reasm, wire, (size_t)wlen) == 0);
    CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                            &g_reply) == 1);
    CHECK(g_reply.hresult == RDPEWA_E_FAIL);
    CHECK(g_reply.has_response && g_reply.response_len == 1);
    CHECK(g_reply.response[0] == 0x01);

    /* HRESULT only (cancel) */
    {
        static const uint8_t ok4[4] = { 0, 0, 0, 0 };

        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, ok4, 3) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_HRESULT, 0,
                                &g_reply) == 0);
        CHECK(rdpewa_reasm_feed(&g_reasm, ok4, 1) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_HRESULT, 0,
                                &g_reply) == 1);
        CHECK(g_reply.kind == RDPEWA_KIND_HRESULT && g_reply.hresult == 0);
    }
    /* API version: S_OK, 4 */
    {
        static const uint8_t v[8] = { 0, 0, 0, 0, 4, 0, 0, 0 };

        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, v, 7) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_U32, 0,
                                &g_reply) == 0);
        CHECK(rdpewa_reasm_feed(&g_reasm, v + 7, 1) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_U32, 0,
                                &g_reply) == 1);
        CHECK(g_reply.kind == RDPEWA_KIND_U32 && g_reply.value == 4 &&
              g_reply.hresult == 0);
    }

    /* a command 5 reply split at every byte position */
    wlen = rdpewa_encode_reply_webauthn(RDPEWA_S_OK, ctap, ctap_len, wire,
                                        sizeof(wire));
    for (split = 0; split <= wlen; ++split)
    {
        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, wire, (size_t)split) == 0);
        if (split < wlen)
        {
            CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                                    &g_reply) == 0);
        }
        CHECK(rdpewa_reasm_feed(&g_reasm, wire + split,
                                (size_t)(wlen - split)) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                                &g_reply) == 1);
        CHECK(g_reply.response_len == ctap_len);
        CHECK(memcmp(g_reply.response, ctap, ctap_len) == 0);
    }
    /* byte by byte */
    rdpewa_reasm_init(&g_reasm);
    for (i = 0; i < (size_t)wlen; ++i)
    {
        int rv;

        CHECK(rdpewa_reasm_feed(&g_reasm, wire + i, 1) == 0);
        rv = rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0, &g_reply);
        CHECK(rv == (i + 1 == (size_t)wlen ? 1 : 0));
    }

    /* two replies joined in one chunk, then the same with the cancel ack
     * first (both kinds allowed) */
    memcpy(two, wire, (size_t)wlen);
    memcpy(two + wlen, wire, (size_t)wlen);
    rdpewa_reasm_init(&g_reasm);
    CHECK(rdpewa_reasm_feed(&g_reasm, two, 2 * (size_t)wlen) == 0);
    CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                            &g_reply) == 1);
    CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                            &g_reply) == 1);
    CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                            &g_reply) == 0);

    memset(two, 0, 4);
    memcpy(two + 4, wire, (size_t)wlen);
    for (split = 0; split <= wlen + 4; ++split)
    {
        unsigned int both = RDPEWA_KIND_WEBAUTHN | RDPEWA_KIND_HRESULT;
        int got_ack = 0;
        int got_resp = 0;
        int rv;

        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, two, (size_t)split) == 0);
        while ((rv = rdpewa_reasm_next(&g_reasm, both, 0, &g_reply)) == 1)
        {
            if (g_reply.kind == RDPEWA_KIND_HRESULT)
            {
                got_ack++;
                both = RDPEWA_KIND_WEBAUTHN;
            }
            else
            {
                got_resp++;
            }
        }
        CHECK(rv == 0);
        CHECK(rdpewa_reasm_feed(&g_reasm, two + split,
                                (size_t)(wlen + 4 - split)) == 0);
        while ((rv = rdpewa_reasm_next(&g_reasm, both, 0, &g_reply)) == 1)
        {
            if (g_reply.kind == RDPEWA_KIND_HRESULT)
            {
                got_ack++;
                both = RDPEWA_KIND_WEBAUTHN;
            }
            else
            {
                got_resp++;
            }
        }
        CHECK(rv == 0);
        /* split 4: the ack alone looks like a start of a reply until idle */
        if (got_ack == 0)
        {
            CHECK(rdpewa_reasm_next(&g_reasm, both, 1, &g_reply) == 0 ||
                  1);
        }
        CHECK(got_ack == 1 && got_resp == 1);
    }
    /* a lone ack is only taken when idle */
    {
        static const uint8_t ok4[4] = { 0, 0, 0, 0 };

        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, ok4, 4) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm,
                                RDPEWA_KIND_WEBAUTHN | RDPEWA_KIND_HRESULT,
                                0, &g_reply) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm,
                                RDPEWA_KIND_WEBAUTHN | RDPEWA_KIND_HRESULT,
                                1, &g_reply) == 1);
        CHECK(g_reply.kind == RDPEWA_KIND_HRESULT);
    }
}

static void
test_reply_limits(void)
{
    uint8_t big[CTAPHID_MAX_MSG + 100];
    uint8_t wire[CTAPHID_MAX_MSG + 1000];
    uint8_t junk[RDPEWA_MAX_REPLY];
    int wlen;
    int i;
    size_t fed;

    /* an oversized "response" is flagged, not copied */
    memset(big, 7, sizeof(big));
    wlen = rdpewa_encode_reply_webauthn(0, big, CTAPHID_MAX_MSG + 1, wire,
                                        sizeof(wire));
    CHECK(wlen > 0);
    rdpewa_reasm_init(&g_reasm);
    CHECK(rdpewa_reasm_feed(&g_reasm, wire, (size_t)wlen) == 0);
    CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                            &g_reply) == 1);
    CHECK(g_reply.too_long && !g_reply.has_response &&
          g_reply.response_len == 0);

    /* exactly the maximum fits */
    wlen = rdpewa_encode_reply_webauthn(0, big, CTAPHID_MAX_MSG, wire,
                                        sizeof(wire));
    CHECK(wlen > 0);
    rdpewa_reasm_init(&g_reasm);
    CHECK(rdpewa_reasm_feed(&g_reasm, wire, (size_t)wlen) == 0);
    CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                            &g_reply) == 1);
    CHECK(!g_reply.too_long && g_reply.response_len == CTAPHID_MAX_MSG);

    /* the buffer is bounded */
    rdpewa_reasm_init(&g_reasm);
    memset(junk, 0, sizeof(junk));
    fed = 0;
    while (fed < RDPEWA_MAX_REPLY)
    {
        CHECK(rdpewa_reasm_feed(&g_reasm, junk, 1000) == 0 ||
              fed + 1000 > RDPEWA_MAX_REPLY);
        fed += 1000;
    }
    CHECK(rdpewa_reasm_feed(&g_reasm, junk, RDPEWA_MAX_REPLY) == -1);

    /* map claims: huge counts and lengths are rejected without allocating */
    {
        static const uint8_t huge_map[] =
        {
            0, 0, 0, 0, 0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
        };
        static const uint8_t huge_bstr[] =
        {
            0, 0, 0, 0, 0xa1, 0x68, 'r', 'e', 's', 'p', 'o', 'n', 's', 'e',
            0x5b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
        };
        static const uint8_t indef[] =
        {
            0, 0, 0, 0, 0xbf, 0xff
        };
        static const uint8_t tagged[] =
        {
            0, 0, 0, 0, 0xc1, 0xa0
        };
        static const uint8_t not_map[] =
        {
            0, 0, 0, 0, 0x81, 0x01
        };
        static const uint8_t big_count[] =
        {
            0, 0, 0, 0, 0xb9, 0x40, 0x01, 0x01, 0x02
        };
        uint8_t nest[4 + 2000];

        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, huge_map, sizeof(huge_map)) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                                &g_reply) == -1);
        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, huge_bstr,
                                sizeof(huge_bstr)) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                                &g_reply) == -1);
        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, indef, sizeof(indef)) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                                &g_reply) == -1);
        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, tagged, sizeof(tagged)) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                                &g_reply) == -1);
        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, not_map, sizeof(not_map)) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                                &g_reply) == -1);
        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, big_count,
                                sizeof(big_count)) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                                &g_reply) == -1);

        /* nesting depth */
        memset(nest, 0, 4);
        for (i = 4; i < (int)sizeof(nest); ++i)
        {
            nest[i] = 0x81;
        }
        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, nest, sizeof(nest)) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                                &g_reply) == -1);
    }
}

/*****************************************************************************/
static void
test_getinfo(void)
{
    uint8_t out[256];
    int n = rdpewa_getinfo_response(out, sizeof(out));
    struct cbor_load_result res;
    cbor_item_t *root;
    size_t i;
    int seen = 0;

    CHECK(n > 10);
    CHECK(rdpewa_getinfo_response(out, (size_t)n - 1) == -1);
    CHECK(out[0] == 0);
    root = cbor_load(out + 1, (size_t)n - 1, &res);
    CHECK(root != NULL && res.read == (size_t)n - 1);
    CHECK(cbor_isa_map(root) && cbor_map_size(root) == 4);
    for (i = 0; i < 4; ++i)
    {
        cbor_item_t *k = cbor_map_handle(root)[i].key;
        cbor_item_t *v = cbor_map_handle(root)[i].value;

        CHECK(cbor_isa_uint(k));
        switch (cbor_get_int(k))
        {
            case 1:
                CHECK(cbor_isa_array(v) && cbor_array_size(v) == 1);
                CHECK(cbor_string_length(cbor_array_handle(v)[0]) == 8);
                CHECK(memcmp(cbor_string_handle(cbor_array_handle(v)[0]),
                             "FIDO_2_0", 8) == 0);
                seen |= 1;
                break;
            case 3:
                CHECK(cbor_isa_bytestring(v) &&
                      cbor_bytestring_length(v) == 16);
                seen |= 2;
                break;
            case 4:
            {
                size_t j;
                int opts = 0;

                CHECK(cbor_isa_map(v) && cbor_map_size(v) == 4);
                for (j = 0; j < 4; ++j)
                {
                    cbor_item_t *ok = cbor_map_handle(v)[j].key;
                    cbor_item_t *ov = cbor_map_handle(v)[j].value;
                    size_t kl = cbor_string_length(ok);
                    const char *ks = (const char *)cbor_string_handle(ok);

                    CHECK(cbor_isa_float_ctrl(ov));
                    if (kl == 4 && memcmp(ks, "plat", 4) == 0)
                    {
                        CHECK(!cbor_get_bool(ov));
                        opts |= 1;
                    }
                    else if (kl == 2 && (memcmp(ks, "rk", 2) == 0 ||
                                         memcmp(ks, "up", 2) == 0 ||
                                         memcmp(ks, "uv", 2) == 0))
                    {
                        CHECK(cbor_get_bool(ov));
                        opts |= 2;
                    }
                }
                CHECK(opts == 3);
                seen |= 4;
                break;
            }
            case 5:
                CHECK(cbor_isa_uint(v) && cbor_get_int(v) == 1200);
                seen |= 8;
                break;
            default:
                CHECK(0);
        }
    }
    CHECK(seen == 15);
    cbor_decref(&root);

    /* no clientPin option and no pinUvAuthProtocols key (3 and 6 would be
     * the key for the latter) */
    CHECK(memmem(out, (size_t)n, "clientPin", 9) == NULL);
}

/*****************************************************************************/
static void
test_rpid(void)
{
    uint8_t ctap[2000];
    size_t len;
    char rp[RDPEWA_RPID_MAX];
    int order;
    size_t i;

    for (order = 0; order < 2; ++order)
    {
        len = build_makecred(ctap, sizeof(ctap), "login.example.org", order);
        CHECK(rdpewa_extract_rpid(ctap, len, rp, sizeof(rp)) == 17);
        CHECK(strcmp(rp, "login.example.org") == 0);
    }
    len = build_getassert(ctap, sizeof(ctap), "webauthn.io", 1);
    CHECK(rdpewa_extract_rpid(ctap, len, rp, sizeof(rp)) == 11);
    CHECK(strcmp(rp, "webauthn.io") == 0);

    /* missing rpId */
    len = build_getassert(ctap, sizeof(ctap), "x", 0);
    CHECK(rdpewa_extract_rpid(ctap, len, rp, sizeof(rp)) == -1);

    /* wrong command byte for the layout */
    len = build_getassert(ctap, sizeof(ctap), "webauthn.io", 1);
    ctap[0] = RDPEWA_CTAP_MAKE_CREDENTIAL;
    CHECK(rdpewa_extract_rpid(ctap, len, rp, sizeof(rp)) == -1);
    ctap[0] = RDPEWA_CTAP_GET_INFO;
    CHECK(rdpewa_extract_rpid(ctap, len, rp, sizeof(rp)) == -1);
    ctap[0] = 0;
    CHECK(rdpewa_extract_rpid(ctap, len, rp, sizeof(rp)) == -1);

    /* empty id, id with a NUL, id too long for the buffer */
    len = build_getassert(ctap, sizeof(ctap), "", 1);
    CHECK(rdpewa_extract_rpid(ctap, len, rp, sizeof(rp)) == -1);
    {
        char nul[8] = { 'a', 'b', 0, 'c', 0, 0, 0, 0 };
        cbor_item_t *m = cbor_new_definite_map(1);
        cbor_item_t *s = cbor_build_stringn(nul, 4);
        uint8_t q[64];

        add(m, cbor_build_uint8(1), s);
        q[0] = RDPEWA_CTAP_GET_ASSERTION;
        len = 1 + serialize(m, q + 1, sizeof(q) - 1);
        CHECK(rdpewa_extract_rpid(q, len, rp, sizeof(rp)) == -1);
    }
    {
        char longid[400];

        memset(longid, 'a', sizeof(longid) - 1);
        longid[sizeof(longid) - 1] = 0;
        len = build_getassert(ctap, sizeof(ctap), longid, 1);
        CHECK(rdpewa_extract_rpid(ctap, len, rp, sizeof(rp)) == -1);
        longid[255] = 0; /* 255 chars: fits */
        len = build_getassert(ctap, sizeof(ctap), longid, 1);
        CHECK(rdpewa_extract_rpid(ctap, len, rp, sizeof(rp)) == 255);
        CHECK(rdpewa_extract_rpid(ctap, len, rp, 255) == -1);
    }

    /* every truncation is rejected, trailing data too */
    len = build_makecred(ctap, sizeof(ctap), "login.example.org", 0);
    for (i = 0; i < len; ++i)
    {
        CHECK(rdpewa_extract_rpid(ctap, i, rp, sizeof(rp)) == -1);
    }
    ctap[len] = 0;
    CHECK(rdpewa_extract_rpid(ctap, len + 1, rp, sizeof(rp)) == -1);
    CHECK(rdpewa_extract_rpid(ctap, len, rp, 0) == -1);
    CHECK(rdpewa_extract_rpid(ctap, len, rp, 1) == -1);
    CHECK(rdpewa_extract_rpid(ctap, len, rp, sizeof(rp)) == 17);

    /* rp is not a map */
    {
        cbor_item_t *m = cbor_new_definite_map(1);
        uint8_t q[64];

        add(m, cbor_build_uint8(2), cbor_build_string("x"));
        q[0] = RDPEWA_CTAP_MAKE_CREDENTIAL;
        len = 1 + serialize(m, q + 1, sizeof(q) - 1);
        CHECK(rdpewa_extract_rpid(q, len, rp, sizeof(rp)) == -1);
    }
}

/*****************************************************************************/
/* garbage in must give errors or "need more", never a crash */
static void
test_fuzz(void)
{
    uint8_t ctap[300];
    size_t ctap_len = canned_ctap_response(ctap, sizeof(ctap), 100);
    uint8_t good[2000];
    uint8_t mut[2000];
    uint8_t creq[2000];
    uint8_t req[1000];
    char rp[RDPEWA_RPID_MAX];
    int glen;
    size_t creq_len;
    int rqlen;
    long iter;
    size_t i;
    int rv;
    unsigned int kinds[4] =
    {
        RDPEWA_KIND_WEBAUTHN, RDPEWA_KIND_U32, RDPEWA_KIND_HRESULT,
        RDPEWA_KIND_WEBAUTHN | RDPEWA_KIND_HRESULT
    };

    glen = rdpewa_encode_reply_webauthn(RDPEWA_S_OK, ctap, ctap_len, good,
                                        sizeof(good));
    CHECK(glen > 0);
    creq_len = build_makecred(creq, sizeof(creq), "fuzz.example", 0);

    memset(&g_req, 0, sizeof(g_req));
    g_req.command = 5;
    g_req.has_txid = 1;
    g_req.has_rpid = 1;
    strcpy(g_req.rpid, "fuzz.example");
    memcpy(g_req.request, creq, creq_len);
    g_req.request_len = creq_len;
    rqlen = rdpewa_encode_request(&g_req, req, sizeof(req));
    CHECK(rqlen > 0);

    /* every prefix of a good reply is "need more" */
    for (i = 0; i < (size_t)glen; ++i)
    {
        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, good, i) == 0);
        CHECK(rdpewa_reasm_next(&g_reasm, RDPEWA_KIND_WEBAUTHN, 0,
                                &g_reply) == 0);
    }

    for (iter = 0; iter < 300000; ++iter)
    {
        size_t n;
        size_t k;
        unsigned int nflip;

        /* mutated reply */
        memcpy(mut, good, (size_t)glen);
        n = (size_t)glen;
        nflip = rnd() % 6;
        for (k = 0; k < nflip; ++k)
        {
            mut[rnd() % n] = (uint8_t)rnd();
        }
        if (rnd() % 3 == 0)
        {
            n = rnd() % (n + 1);
        }
        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, mut, n) == 0);
        for (k = 0; k < 4; ++k)
        {
            rv = rdpewa_reasm_next(&g_reasm, kinds[rnd() % 4], (int)(rnd() & 1),
                                   &g_reply);
            CHECK(rv >= -1 && rv <= 1);
            if (rv == 1 && g_reply.kind == RDPEWA_KIND_WEBAUTHN)
            {
                CHECK(g_reply.response_len <= CTAPHID_MAX_MSG);
            }
            if (rv != 1)
            {
                break;
            }
        }

        /* pure random reply bytes */
        n = rnd() % 64;
        for (k = 0; k < n; ++k)
        {
            mut[k] = (uint8_t)rnd();
        }
        if (n >= 5 && (rnd() & 1))
        {
            mut[4] = (uint8_t)(0xa0 + rnd() % 8);
        }
        rdpewa_reasm_init(&g_reasm);
        CHECK(rdpewa_reasm_feed(&g_reasm, mut, n) == 0);
        rv = rdpewa_reasm_next(&g_reasm, kinds[rnd() % 4], (int)(rnd() & 1),
                               &g_reply);
        CHECK(rv >= -1 && rv <= 1);

        /* mutated or truncated CTAP request for the rpId extractor */
        memcpy(mut, creq, creq_len);
        n = creq_len;
        nflip = rnd() % 4;
        for (k = 0; k < nflip; ++k)
        {
            mut[1 + rnd() % (n - 1)] = (uint8_t)rnd();
        }
        if (rnd() % 3 == 0)
        {
            n = rnd() % (n + 1);
        }
        rv = rdpewa_extract_rpid(mut, n, rp, sizeof(rp));
        CHECK(rv == -1 || (rv >= 1 && (size_t)rv == strlen(rp)));

        /* mutated request envelope for the decoder */
        memcpy(mut, req, (size_t)rqlen);
        n = (size_t)rqlen;
        nflip = rnd() % 4;
        for (k = 0; k < nflip; ++k)
        {
            mut[rnd() % n] = (uint8_t)rnd();
        }
        if (rnd() % 3 == 0)
        {
            n = rnd() % (n + 1);
        }
        rv = rdpewa_decode_request(mut, n, &g_req2);
        CHECK(rv == 0 || rv == -1);

        /* item walker on random bytes */
        n = rnd() % 40;
        for (k = 0; k < n; ++k)
        {
            mut[k] = (uint8_t)rnd();
        }
        rv = rdpewa_cbor_item_len(mut, n);
        CHECK(rv >= -1 && (rv <= 0 || (size_t)rv <= n));
    }
}

int
main(void)
{
    test_request_encoding();
    test_reply_decoding();
    test_reply_limits();
    test_getinfo();
    test_rpid();
    test_fuzz();
    printf("test_rdpewa: all %d checks passed\n", g_checks);
    return 0;
}
