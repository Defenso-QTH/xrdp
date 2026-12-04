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
 * MS-RDPEWA (WebAuthn redirection virtual channel), server side.
 *
 * Pure: no I/O. Encodes requests and decodes replies as spoken by the
 * FreeRDP client (channels/rdpewa), reassembles replies from arbitrary
 * chunks of DVC data, answers CTAP2 getInfo locally and extracts the rpId
 * from CTAP2 requests.
 *
 * Wire formats (from the FreeRDP client):
 * request: one CBOR map with text keys "command", "request" (bstr),
 *          "flags", "timeout", "transactionId" (16 bytes), "rpId"
 * reply to command 5 (WebAuthn): u32le HRESULT, then a CBOR map with
 *          "deviceInfo", "status" and "response" (bstr: CTAP status byte
 *          followed by the CTAP CBOR response)
 * reply to command 8 (API version): u32le HRESULT, u32le version
 * reply to command 7 (cancel): u32le HRESULT
 */

#if !defined(RDPEWA_H)
#define RDPEWA_H

#include <stddef.h>
#include <stdint.h>

#include "ctaphid.h"

#define RDPEWA_CMD_WEBAUTHN 5
#define RDPEWA_CMD_IUVPAA 6
#define RDPEWA_CMD_CANCEL 7
#define RDPEWA_CMD_API_VERSION 8

#define RDPEWA_S_OK 0
#define RDPEWA_E_FAIL ((int32_t)0x80004005)

#define RDPEWA_CTAP_MAKE_CREDENTIAL 0x01
#define RDPEWA_CTAP_GET_ASSERTION 0x02
#define RDPEWA_CTAP_GET_INFO 0x04
#define RDPEWA_CTAP_GET_NEXT_ASSERTION 0x08

/* CTAP2 status codes used by the agent */
#define CTAP1_ERR_INVALID_COMMAND 0x01
#define CTAP2_ERR_INVALID_CBOR 0x12
#define CTAP2_ERR_NOT_ALLOWED 0x30
#define CTAP2_ERR_KEEPALIVE_CANCEL 0x2d
#define CTAP2_ERR_OPERATION_DENIED 0x27
#define CTAP2_ERR_USER_ACTION_TIMEOUT 0x2f
#define CTAP1_ERR_OTHER 0x7f

/* upper bound of one reply, and of one encoded request */
#define RDPEWA_MAX_REPLY 16384
#define RDPEWA_MAX_REQUEST 16384
#define RDPEWA_RPID_MAX 256

/* a request, as encoded by the server and decoded by the client */
struct rdpewa_request
{
    uint32_t command;
    uint32_t flags;
    uint32_t timeout;
    int has_flags;
    int has_timeout;
    int has_txid;
    int has_rpid;
    uint8_t txid[16];
    char rpid[RDPEWA_RPID_MAX];
    size_t request_len;
    uint8_t request[CTAPHID_MAX_MSG + 1];
};

/* Encode a request. Returns its length, or -1 (bad arguments, no room). */
int
rdpewa_encode_request(const struct rdpewa_request *req,
                      uint8_t *out, size_t out_size);

/* Decode a request the way the FreeRDP client does (used by the test
 * stand-ins). Returns 0, or -1 if malformed. */
int
rdpewa_decode_request(const uint8_t *data, size_t len,
                      struct rdpewa_request *req);

/* Length of the first CBOR item in p: >0 its length, 0 more data needed,
 * -1 invalid (or not supported: indefinite lengths, tags, nesting > 16,
 * items claiming more than RDPEWA_MAX_REPLY bytes). */
int
rdpewa_cbor_item_len(const uint8_t *p, size_t len);

/* Kinds of reply, a bit mask */
#define RDPEWA_KIND_HRESULT 0x01 /* u32 HRESULT only (cancel) */
#define RDPEWA_KIND_U32 0x02     /* HRESULT + u32 (API version) */
#define RDPEWA_KIND_WEBAUTHN 0x04 /* HRESULT + CBOR map */

struct rdpewa_reply
{
    unsigned int kind;
    int32_t hresult;
    uint32_t value;          /* KIND_U32 */
    int has_response;        /* KIND_WEBAUTHN */
    int too_long;            /* response did not fit; response_len = 0 */
    uint32_t status;         /* "status" key of the map */
    size_t response_len;     /* CTAP status byte + CTAP CBOR, at least 1 */
    uint8_t response[CTAPHID_MAX_MSG];
};

struct rdpewa_reasm
{
    uint8_t buf[RDPEWA_MAX_REPLY];
    size_t len;
    size_t consumed; /* bytes of the last returned reply, dropped lazily */
};

void
rdpewa_reasm_init(struct rdpewa_reasm *r);

/* Append DVC data. Returns 0, or -1 if the buffer would overflow (the
 * stream is then garbage; the caller closes the channel). */
int
rdpewa_reasm_feed(struct rdpewa_reasm *r, const uint8_t *data, size_t len);

/*
 * Extract the next complete reply.
 * kinds: the kinds the caller may be waiting for. A lone 4-byte HRESULT is
 * ambiguous against the start of a WEBAUTHN reply when both kinds are
 * allowed; it is only taken as HRESULT when idle is non-zero (the caller
 * saw no further data for a short while).
 * Returns 1 and fills reply, 0 if more data is needed, -1 if malformed.
 */
int
rdpewa_reasm_next(struct rdpewa_reasm *r, unsigned int kinds, int idle,
                  struct rdpewa_reply *reply);

/* Encode a command 5 reply the way the FreeRDP client does (test stand-ins).
 * response = CTAP status byte + CTAP CBOR. Returns length or -1. */
int
rdpewa_encode_reply_webauthn(int32_t hresult, const uint8_t *response,
                             size_t response_len, uint8_t *out,
                             size_t out_size);

/* The local CTAP2 getInfo answer: CTAP status byte (0) + CBOR map.
 * Returns the length, or -1 if out is too small. */
int
rdpewa_getinfo_response(uint8_t *out, size_t out_size);

/*
 * Extract the relying party id from a CTAP2 request (ctap[0] = command 1 or
 * 2, then the CBOR map). Returns the length of the id written to out (NUL
 * terminated), or -1 if the request is malformed or the id is empty, too
 * long or contains a NUL.
 */
int
rdpewa_extract_rpid(const uint8_t *ctap, size_t len, char *out,
                    size_t out_size);

#endif
