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

#if defined(HAVE_CONFIG_H)
#include "config_ac.h"
#endif

#include <stdlib.h>
#include <string.h>

#include <cbor.h>

#include "rdpewa.h"

#define MAX_DEPTH 16

/*****************************************************************************/
/* CBOR structure walker: validates and measures one item without allocating.
 * Returns 1 ok, 0 need more data, -1 invalid. */
static int
walk(const uint8_t *p, size_t len, size_t *pos, int depth)
{
    uint8_t ib;
    unsigned int mt;
    unsigned int ai;
    uint64_t arg = 0;
    size_t hdr;
    size_t i;
    size_t count;
    int rv;

    if (depth > MAX_DEPTH)
    {
        return -1;
    }
    if (*pos >= len)
    {
        return 0;
    }
    ib = p[*pos];
    mt = ib >> 5;
    ai = ib & 0x1f;
    if (ai < 24)
    {
        arg = ai;
        hdr = 1;
    }
    else if (ai >= 24 && ai <= 27)
    {
        size_t n = (size_t)1 << (ai - 24);

        if (len - *pos < 1 + n)
        {
            return 0;
        }
        for (i = 0; i < n; ++i)
        {
            arg = (arg << 8) | p[*pos + 1 + i];
        }
        hdr = 1 + n;
    }
    else
    {
        return -1; /* reserved values and indefinite lengths */
    }

    switch (mt)
    {
        case 0:
        case 1:
            *pos += hdr;
            return 1;

        case 2:
        case 3:
            if (arg > RDPEWA_MAX_REPLY)
            {
                return -1;
            }
            if (len - *pos - hdr < (size_t)arg)
            {
                return 0;
            }
            *pos += hdr + (size_t)arg;
            return 1;

        case 4:
        case 5:
            if (arg > RDPEWA_MAX_REPLY)
            {
                return -1;
            }
            count = (size_t)arg * (mt == 5 ? 2 : 1);
            *pos += hdr;
            for (i = 0; i < count; ++i)
            {
                rv = walk(p, len, pos, depth + 1);
                if (rv != 1)
                {
                    return rv;
                }
            }
            return 1;

        case 6:
            return -1;

        default:
            /* simple values and floats; a break (ai 31) was rejected above */
            *pos += hdr;
            return 1;
    }
}

/*****************************************************************************/
int
rdpewa_cbor_item_len(const uint8_t *p, size_t len)
{
    size_t pos = 0;
    int rv;

    rv = walk(p, len, &pos, 0);
    if (rv == 1)
    {
        return (int)pos;
    }
    return rv;
}

/*****************************************************************************/
/* Load exactly one validated CBOR item that spans all of p */
static cbor_item_t *
load_exact(const uint8_t *p, size_t len)
{
    struct cbor_load_result res;
    cbor_item_t *item;
    int n = rdpewa_cbor_item_len(p, len);

    if (n <= 0 || (size_t)n != len)
    {
        return NULL;
    }
    item = cbor_load(p, len, &res);
    if (item == NULL || res.error.code != CBOR_ERR_NONE ||
            res.read != len)
    {
        if (item != NULL)
        {
            cbor_decref(&item);
        }
        return NULL;
    }
    return item;
}

/*****************************************************************************/
static int
key_is(const cbor_item_t *key, const char *name)
{
    size_t n = strlen(name);

    return cbor_isa_string(key) && cbor_string_is_definite(key) &&
           cbor_string_length(key) == n &&
           memcmp(cbor_string_handle(key), name, n) == 0;
}

/*****************************************************************************/
/* Add a pair and drop our references; on failure nothing leaks. */
static int
map_put(cbor_item_t *map, const char *key, cbor_item_t *value)
{
    cbor_item_t *k = cbor_build_string(key);
    int ok = 0;

    if (k != NULL && value != NULL)
    {
        struct cbor_pair pair;

        pair.key = k;
        pair.value = value;
        ok = cbor_map_add(map, pair);
    }
    if (k != NULL)
    {
        cbor_decref(&k);
    }
    if (value != NULL)
    {
        cbor_decref(&value);
    }
    return ok ? 0 : -1;
}

/*****************************************************************************/
/* shortest encoding of an unsigned integer */
static cbor_item_t *
build_uint(uint32_t v)
{
    if (v <= 0xff)
    {
        return cbor_build_uint8((uint8_t)v);
    }
    if (v <= 0xffff)
    {
        return cbor_build_uint16((uint16_t)v);
    }
    return cbor_build_uint32(v);
}

/*****************************************************************************/
int
rdpewa_encode_request(const struct rdpewa_request *req,
                      uint8_t *out, size_t out_size)
{
    cbor_item_t *map;
    size_t entries = 1;
    size_t n = 0;
    int rv = -1;

    if (req->request_len > CTAPHID_MAX_MSG)
    {
        return -1;
    }
    if (req->request_len > 0)
    {
        ++entries;
    }
    entries += (size_t)(req->has_flags != 0) + (req->has_timeout != 0) +
               (req->has_txid != 0) + (req->has_rpid != 0);

    map = cbor_new_definite_map(entries);
    if (map == NULL)
    {
        return -1;
    }
    if (map_put(map, "command", build_uint(req->command)) != 0)
    {
        goto done;
    }
    if (req->request_len > 0 &&
            map_put(map, "request",
                    cbor_build_bytestring(req->request,
                                          req->request_len)) != 0)
    {
        goto done;
    }
    if (req->has_flags &&
            map_put(map, "flags", build_uint(req->flags)) != 0)
    {
        goto done;
    }
    if (req->has_timeout &&
            map_put(map, "timeout", build_uint(req->timeout)) != 0)
    {
        goto done;
    }
    if (req->has_txid &&
            map_put(map, "transactionId",
                    cbor_build_bytestring(req->txid, 16)) != 0)
    {
        goto done;
    }
    if (req->has_rpid)
    {
        if (memchr(req->rpid, 0, sizeof(req->rpid)) == NULL ||
                map_put(map, "rpId", cbor_build_string(req->rpid)) != 0)
        {
            goto done;
        }
    }

    n = cbor_serialized_size(map);
    if (n == 0 || n > out_size || n > RDPEWA_MAX_REQUEST)
    {
        goto done;
    }
    if (cbor_serialize(map, out, out_size) != n)
    {
        goto done;
    }
    rv = (int)n;
done:
    cbor_decref(&map);
    return rv;
}

/*****************************************************************************/
/* returns 0 ok (value set), -1 not a uint32 */
static int
get_u32(const cbor_item_t *v, uint32_t *out)
{
    uint64_t x;

    if (!cbor_isa_uint(v))
    {
        return -1;
    }
    x = cbor_get_int(v);
    if (x > UINT32_MAX)
    {
        return -1;
    }
    *out = (uint32_t)x;
    return 0;
}

/*****************************************************************************/
int
rdpewa_decode_request(const uint8_t *data, size_t len,
                      struct rdpewa_request *req)
{
    cbor_item_t *root;
    struct cbor_pair *pairs;
    size_t n;
    size_t i;
    unsigned int seen = 0;
    int rv = -1;

    memset(req, 0, sizeof(*req));
    root = load_exact(data, len);
    if (root == NULL || !cbor_isa_map(root))
    {
        goto done;
    }
    n = cbor_map_size(root);
    pairs = cbor_map_handle(root);
    for (i = 0; i < n; ++i)
    {
        const cbor_item_t *k = pairs[i].key;
        const cbor_item_t *v = pairs[i].value;
        unsigned int bit;

        if (!cbor_isa_string(k))
        {
            continue;
        }
        if (key_is(k, "rpId"))
        {
            bit = 1;
            if (seen & bit)
            {
                goto done;
            }
            seen |= bit;
            if (cbor_isa_string(v))
            {
                size_t sl = cbor_string_length(v);

                if (sl >= sizeof(req->rpid))
                {
                    sl = sizeof(req->rpid) - 1;
                }
                memcpy(req->rpid, cbor_string_handle(v), sl);
                req->rpid[sl] = '\0';
                req->has_rpid = 1;
            }
        }
        else if (key_is(k, "flags"))
        {
            bit = 2;
            if ((seen & bit) || get_u32(v, &req->flags) != 0)
            {
                goto done;
            }
            seen |= bit;
            req->has_flags = 1;
        }
        else if (key_is(k, "command"))
        {
            bit = 4;
            if ((seen & bit) || get_u32(v, &req->command) != 0)
            {
                goto done;
            }
            seen |= bit;
        }
        else if (key_is(k, "request"))
        {
            bit = 8;
            if ((seen & bit) || !cbor_isa_bytestring(v) ||
                    cbor_bytestring_length(v) > CTAPHID_MAX_MSG)
            {
                goto done;
            }
            seen |= bit;
            req->request_len = cbor_bytestring_length(v);
            memcpy(req->request, cbor_bytestring_handle(v), req->request_len);
        }
        else if (key_is(k, "timeout"))
        {
            bit = 16;
            if ((seen & bit) || get_u32(v, &req->timeout) != 0)
            {
                goto done;
            }
            seen |= bit;
            req->has_timeout = 1;
        }
        else if (key_is(k, "transactionId"))
        {
            bit = 32;
            if ((seen & bit) || !cbor_isa_bytestring(v) ||
                    cbor_bytestring_length(v) != 16)
            {
                goto done;
            }
            seen |= bit;
            memcpy(req->txid, cbor_bytestring_handle(v), 16);
            req->has_txid = 1;
        }
    }
    if (req->command == 0)
    {
        goto done;
    }
    rv = 0;
done:
    if (root != NULL)
    {
        cbor_decref(&root);
    }
    return rv;
}

/*****************************************************************************/
void
rdpewa_reasm_init(struct rdpewa_reasm *r)
{
    r->len = 0;
    r->consumed = 0;
}

/*****************************************************************************/
static void
reasm_drop(struct rdpewa_reasm *r)
{
    if (r->consumed > 0)
    {
        memmove(r->buf, r->buf + r->consumed, r->len - r->consumed);
        r->len -= r->consumed;
        r->consumed = 0;
    }
}

/*****************************************************************************/
int
rdpewa_reasm_feed(struct rdpewa_reasm *r, const uint8_t *data, size_t len)
{
    reasm_drop(r);
    if (len > sizeof(r->buf) - r->len)
    {
        return -1;
    }
    memcpy(r->buf + r->len, data, len);
    r->len += len;
    return 0;
}

/*****************************************************************************/
static int32_t
get_le32(const uint8_t *p)
{
    return (int32_t)((uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                     ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24));
}

/*****************************************************************************/
/* The CBOR map following the HRESULT. 1 ok, 0 need more, -1 malformed. */
static int
parse_webauthn_map(struct rdpewa_reasm *r, struct rdpewa_reply *reply)
{
    int n = rdpewa_cbor_item_len(r->buf + 4, r->len - 4);
    cbor_item_t *root;
    struct cbor_pair *pairs;
    size_t cnt;
    size_t i;

    if (n <= 0)
    {
        return n;
    }
    root = load_exact(r->buf + 4, (size_t)n);
    if (root == NULL || !cbor_isa_map(root))
    {
        if (root != NULL)
        {
            cbor_decref(&root);
        }
        return -1;
    }
    cnt = cbor_map_size(root);
    pairs = cbor_map_handle(root);
    for (i = 0; i < cnt; ++i)
    {
        const cbor_item_t *k = pairs[i].key;
        const cbor_item_t *v = pairs[i].value;

        if (key_is(k, "status") && cbor_isa_uint(v) &&
                cbor_get_int(v) <= UINT32_MAX)
        {
            reply->status = (uint32_t)cbor_get_int(v);
        }
        else if (key_is(k, "response") && cbor_isa_bytestring(v))
        {
            size_t l = cbor_bytestring_length(v);

            if (l >= 1 && l <= sizeof(reply->response))
            {
                memcpy(reply->response, cbor_bytestring_handle(v), l);
                reply->response_len = l;
                reply->has_response = 1;
            }
            else if (l > sizeof(reply->response))
            {
                reply->too_long = 1;
            }
        }
    }
    cbor_decref(&root);
    r->consumed = 4 + (size_t)n;
    return 1;
}

/*****************************************************************************/
int
rdpewa_reasm_next(struct rdpewa_reasm *r, unsigned int kinds, int idle,
                  struct rdpewa_reply *reply)
{
    int rv;

    reasm_drop(r);
    memset(reply, 0, offsetof(struct rdpewa_reply, response));
    if (r->len < 4)
    {
        return 0;
    }
    reply->hresult = get_le32(r->buf);

    if ((kinds & RDPEWA_KIND_WEBAUTHN) &&
            (kinds & (RDPEWA_KIND_HRESULT | RDPEWA_KIND_U32)))
    {
        /* ambiguous: a map head after the HRESULT means WEBAUTHN */
        if (r->len == 4)
        {
            if (!idle)
            {
                return 0;
            }
            kinds &= ~(unsigned int)RDPEWA_KIND_WEBAUTHN;
        }
        else if (r->buf[4] >= 0xa0 && r->buf[4] <= 0xb7)
        {
            kinds = RDPEWA_KIND_WEBAUTHN;
        }
        else
        {
            kinds &= ~(unsigned int)RDPEWA_KIND_WEBAUTHN;
        }
    }

    if (kinds & RDPEWA_KIND_WEBAUTHN)
    {
        reply->kind = RDPEWA_KIND_WEBAUTHN;
        rv = parse_webauthn_map(r, reply);
        if (rv != 1)
        {
            return rv;
        }
        return 1;
    }
    if (kinds & RDPEWA_KIND_U32)
    {
        if (r->len < 8)
        {
            return 0;
        }
        reply->kind = RDPEWA_KIND_U32;
        reply->value = (uint32_t)get_le32(r->buf + 4);
        r->consumed = 8;
        return 1;
    }
    if (kinds & RDPEWA_KIND_HRESULT)
    {
        reply->kind = RDPEWA_KIND_HRESULT;
        r->consumed = 4;
        return 1;
    }
    return -1;
}

/*****************************************************************************/
int
rdpewa_encode_reply_webauthn(int32_t hresult, const uint8_t *response,
                             size_t response_len, uint8_t *out,
                             size_t out_size)
{
    static const uint8_t zero_guid[16] = { 0 };
    cbor_item_t *root = cbor_new_definite_map(3);
    cbor_item_t *di = cbor_new_definite_map(11);
    size_t n;
    int rv = -1;

    if (root == NULL || di == NULL || out_size < 4)
    {
        goto done;
    }
    if (map_put(di, "maxMsgSize", cbor_build_uint16(1200)) != 0 ||
            map_put(di, "maxSerializedLargeBlobArray",
                    cbor_build_uint16(0)) != 0 ||
            map_put(di, "providerType", cbor_build_string("WebAuthN")) != 0 ||
            map_put(di, "providerName", cbor_build_string("test")) != 0 ||
            map_put(di, "devicePath", cbor_build_string("/dev/null")) != 0 ||
            map_put(di, "Manufacturer", cbor_build_string("test")) != 0 ||
            map_put(di, "Product", cbor_build_string("test")) != 0 ||
            map_put(di, "aaGuid", cbor_build_bytestring(zero_guid, 16)) != 0 ||
            map_put(di, "uvStatus", cbor_build_uint8(0)) != 0 ||
            map_put(di, "uvRetries", cbor_build_uint8(0)) != 0 ||
            map_put(di, "transports", cbor_build_uint8(1)) != 0)
    {
        goto done;
    }
    if (map_put(root, "deviceInfo", di) != 0)
    {
        di = NULL;
        goto done;
    }
    di = NULL;
    if (map_put(root, "status", cbor_build_uint8(0)) != 0 ||
            map_put(root, "response",
                    cbor_build_bytestring(response, response_len)) != 0)
    {
        goto done;
    }
    n = cbor_serialized_size(root);
    if (n == 0 || n > out_size - 4)
    {
        goto done;
    }
    out[0] = (uint8_t)(uint32_t)hresult;
    out[1] = (uint8_t)((uint32_t)hresult >> 8);
    out[2] = (uint8_t)((uint32_t)hresult >> 16);
    out[3] = (uint8_t)((uint32_t)hresult >> 24);
    if (cbor_serialize(root, out + 4, out_size - 4) != n)
    {
        goto done;
    }
    rv = (int)(4 + n);
done:
    if (di != NULL)
    {
        cbor_decref(&di);
    }
    if (root != NULL)
    {
        cbor_decref(&root);
    }
    return rv;
}

/*****************************************************************************/
int
rdpewa_getinfo_response(uint8_t *out, size_t out_size)
{
    static const uint8_t info[] =
    {
        0x00,                       /* CTAP2_OK */
        0xa4,                       /* map(4) */
        0x01, 0x81, 0x68, 'F', 'I', 'D', 'O', '_', '2', '_', '0',
        0x03, 0x50,                 /* aaguid, 16 zero bytes */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0x04, 0xa4,                 /* options */
        0x62, 'r', 'k', 0xf5,
        0x62, 'u', 'p', 0xf5,
        0x62, 'u', 'v', 0xf5,
        0x64, 'p', 'l', 'a', 't', 0xf4,
        0x05, 0x19, 0x04, 0xb0      /* maxMsgSize 1200 */
    };

    if (out_size < sizeof(info))
    {
        return -1;
    }
    memcpy(out, info, sizeof(info));
    return (int)sizeof(info);
}

/*****************************************************************************/
int
rdpewa_extract_rpid(const uint8_t *ctap, size_t len, char *out,
                    size_t out_size)
{
    cbor_item_t *root;
    struct cbor_pair *pairs;
    size_t n;
    size_t i;
    const cbor_item_t *id = NULL;
    int rv = -1;

    if (len < 2 || out_size < 2 ||
            (ctap[0] != RDPEWA_CTAP_MAKE_CREDENTIAL &&
             ctap[0] != RDPEWA_CTAP_GET_ASSERTION))
    {
        return -1;
    }
    root = load_exact(ctap + 1, len - 1);
    if (root == NULL || !cbor_isa_map(root))
    {
        goto done;
    }
    n = cbor_map_size(root);
    pairs = cbor_map_handle(root);
    for (i = 0; i < n && id == NULL; ++i)
    {
        const cbor_item_t *k = pairs[i].key;
        const cbor_item_t *v = pairs[i].value;

        if (!cbor_isa_uint(k))
        {
            continue;
        }
        if (ctap[0] == RDPEWA_CTAP_MAKE_CREDENTIAL && cbor_get_int(k) == 2)
        {
            size_t m;
            size_t j;
            struct cbor_pair *rp;

            if (!cbor_isa_map(v))
            {
                goto done;
            }
            m = cbor_map_size(v);
            rp = cbor_map_handle(v);
            for (j = 0; j < m; ++j)
            {
                if (key_is(rp[j].key, "id"))
                {
                    id = rp[j].value;
                    break;
                }
            }
        }
        else if (ctap[0] == RDPEWA_CTAP_GET_ASSERTION &&
                 cbor_get_int(k) == 1)
        {
            id = v;
        }
    }
    if (id != NULL && cbor_isa_string(id) && cbor_string_is_definite(id))
    {
        size_t l = cbor_string_length(id);

        if (l >= 1 && l < out_size &&
                memchr(cbor_string_handle(id), 0, l) == NULL)
        {
            memcpy(out, cbor_string_handle(id), l);
            out[l] = '\0';
            rv = (int)l;
        }
    }
done:
    if (root != NULL)
    {
        cbor_decref(&root);
    }
    return rv;
}
