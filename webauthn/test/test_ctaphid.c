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
 * Unit tests of the CTAPHID state machine
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../ctaphid.h"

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

static struct ctaphid g_c;
static uint64_t g_now = 1000;

static void
be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t
rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

/* feed an initialization packet */
static enum ctaphid_event
send_init(uint32_t cid, uint8_t cmd, uint16_t bcnt, const uint8_t *data,
          size_t n)
{
    uint8_t r[64];

    memset(r, 0, sizeof(r));
    be32(r, cid);
    r[4] = (uint8_t)(0x80 | cmd);
    r[5] = (uint8_t)(bcnt >> 8);
    r[6] = (uint8_t)bcnt;
    if (n > 57)
    {
        n = 57;
    }
    if (n > 0)
    {
        memcpy(r + 7, data, n);
    }
    return ctaphid_input(&g_c, r, g_now);
}

static enum ctaphid_event
send_cont(uint32_t cid, uint8_t seq, const uint8_t *data, size_t n)
{
    uint8_t r[64];

    memset(r, 0, sizeof(r));
    be32(r, cid);
    r[4] = seq;
    if (n > 59)
    {
        n = 59;
    }
    memcpy(r + 5, data, n);
    return ctaphid_input(&g_c, r, g_now);
}

/* send a whole message; returns the event of the last packet */
static enum ctaphid_event
send_msg(uint32_t cid, uint8_t cmd, const uint8_t *data, size_t len)
{
    enum ctaphid_event ev;
    size_t off;
    uint8_t seq = 0;

    ev = send_init(cid, cmd, (uint16_t)len, data, len);
    off = len < 57 ? len : 57;
    while (off < len)
    {
        ev = send_cont(cid, seq++, data + off, len - off);
        off += (len - off) < 59 ? (len - off) : 59;
    }
    return ev;
}

/* reassemble the next complete message from the output queue.
 * Returns its length, or -1 if no report was queued. */
static int
recv_msg(uint32_t *cid, uint8_t *cmd, uint8_t *data, size_t cap)
{
    uint8_t r[64];
    size_t bcnt;
    size_t got;
    size_t n;
    uint8_t seq = 0;

    if (!ctaphid_pop_report(&g_c, r))
    {
        return -1;
    }
    CHECK(r[4] & 0x80);
    *cid = rd32(r);
    *cmd = r[4] & 0x7f;
    bcnt = ((size_t)r[5] << 8) | r[6];
    CHECK(bcnt <= cap);
    n = bcnt < 57 ? bcnt : 57;
    memcpy(data, r + 7, n);
    got = n;
    while (got < bcnt)
    {
        CHECK(ctaphid_pop_report(&g_c, r));
        CHECK(rd32(r) == *cid);
        CHECK(r[4] == seq);
        seq++;
        n = bcnt - got < 59 ? bcnt - got : 59;
        memcpy(data + got, r + 5, n);
        got += n;
    }
    return (int)bcnt;
}

static void
expect_error(uint32_t cid, uint8_t code)
{
    uint8_t d[64];
    uint8_t cmd;
    uint32_t c;
    int n = recv_msg(&c, &cmd, d, sizeof(d));

    CHECK(n == 1);
    CHECK(cmd == CTAPHID_CMD_ERROR);
    CHECK(c == cid);
    CHECK(d[0] == code);
}

static void
expect_empty(void)
{
    uint8_t r[64];

    CHECK(!ctaphid_pop_report(&g_c, r));
}

static void
fresh(void)
{
    ctaphid_init(&g_c, 0x1000);
    g_now = 1000;
}

/* allocate a channel by the book */
static uint32_t
alloc_cid(void)
{
    uint8_t nonce[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t d[64];
    uint8_t cmd;
    uint32_t cid;
    int n;

    CHECK(send_msg(CTAPHID_BROADCAST_CID, CTAPHID_CMD_INIT, nonce, 8) ==
          CTAPHID_EV_NONE);
    n = recv_msg(&cid, &cmd, d, sizeof(d));
    CHECK(n == 17);
    return rd32(d + 8);
}

static void
test_init(void)
{
    uint8_t nonce[8] = { 0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4 };
    uint8_t d[64];
    uint8_t cmd;
    uint32_t cid;
    uint32_t c1;
    uint32_t c2;
    int n;

    fresh();
    CHECK(send_msg(CTAPHID_BROADCAST_CID, CTAPHID_CMD_INIT, nonce, 8) ==
          CTAPHID_EV_NONE);
    n = recv_msg(&cid, &cmd, d, sizeof(d));
    CHECK(n == 17);
    CHECK(cid == CTAPHID_BROADCAST_CID);
    CHECK(cmd == CTAPHID_CMD_INIT);
    CHECK(memcmp(d, nonce, 8) == 0);
    c1 = rd32(d + 8);
    CHECK(c1 != 0 && c1 != CTAPHID_BROADCAST_CID);
    CHECK(d[12] == 2);
    CHECK(d[16] == (CTAPHID_CAPFLAG_CBOR | CTAPHID_CAPFLAG_NMSG));
    CHECK((d[16] & CTAPHID_CAPFLAG_WINK) == 0);
    expect_empty();

    /* a second allocation yields a different id */
    c2 = alloc_cid();
    CHECK(c2 != c1);

    /* INIT with a wrong length on the broadcast channel */
    CHECK(send_msg(CTAPHID_BROADCAST_CID, CTAPHID_CMD_INIT, nonce, 7) ==
          CTAPHID_EV_NONE);
    expect_error(CTAPHID_BROADCAST_CID, CTAPHID_ERR_INVALID_LEN);

    /* anything but INIT on the broadcast channel */
    CHECK(send_msg(CTAPHID_BROADCAST_CID, CTAPHID_CMD_PING, nonce, 8) ==
          CTAPHID_EV_NONE);
    expect_error(CTAPHID_BROADCAST_CID, CTAPHID_ERR_INVALID_CHANNEL);

    /* unicast resync keeps the channel */
    CHECK(send_msg(c1, CTAPHID_CMD_INIT, nonce, 8) == CTAPHID_EV_NONE);
    n = recv_msg(&cid, &cmd, d, sizeof(d));
    CHECK(n == 17 && cid == c1 && rd32(d + 8) == c1);

    /* channel 0 and unknown channels */
    CHECK(send_msg(0, CTAPHID_CMD_PING, nonce, 8) == CTAPHID_EV_NONE);
    expect_error(0, CTAPHID_ERR_INVALID_CHANNEL);
    CHECK(send_msg(0x77777777, CTAPHID_CMD_PING, nonce, 8) ==
          CTAPHID_EV_NONE);
    expect_error(0x77777777, CTAPHID_ERR_INVALID_CHANNEL);
}

static void
test_ping_long(void)
{
    uint8_t msg[3000];
    uint8_t out[3000];
    uint8_t cmd;
    uint32_t cid;
    uint32_t ch;
    size_t i;
    int n;

    fresh();
    ch = alloc_cid();
    for (i = 0; i < sizeof(msg); ++i)
    {
        msg[i] = (uint8_t)(i * 7 + 3);
    }
    CHECK(send_msg(ch, CTAPHID_CMD_PING, msg, sizeof(msg)) ==
          CTAPHID_EV_NONE);
    n = recv_msg(&cid, &cmd, out, sizeof(out));
    CHECK(n == (int)sizeof(msg));
    CHECK(cid == ch && cmd == CTAPHID_CMD_PING);
    CHECK(memcmp(msg, out, sizeof(msg)) == 0);
    expect_empty();

    /* empty and one-packet pings */
    CHECK(send_msg(ch, CTAPHID_CMD_PING, msg, 0) == CTAPHID_EV_NONE);
    CHECK(recv_msg(&cid, &cmd, out, sizeof(out)) == 0);
    CHECK(send_msg(ch, CTAPHID_CMD_PING, msg, 57) == CTAPHID_EV_NONE);
    CHECK(recv_msg(&cid, &cmd, out, sizeof(out)) == 57);
    CHECK(send_msg(ch, CTAPHID_CMD_PING, msg, 58) == CTAPHID_EV_NONE);
    CHECK(recv_msg(&cid, &cmd, out, sizeof(out)) == 58);
    CHECK(memcmp(msg, out, 58) == 0);
}

static void
test_cbor_roundtrip(void)
{
    static uint8_t req[CTAPHID_MAX_MSG];
    static uint8_t resp[CTAPHID_MAX_MSG];
    static uint8_t out[CTAPHID_MAX_MSG];
    const uint8_t *got;
    size_t len;
    size_t i;
    uint8_t cmd;
    uint32_t cid;
    uint32_t ch;
    int n;
    unsigned int reports = 0;
    uint8_t r[64];

    fresh();
    ch = alloc_cid();
    for (i = 0; i < sizeof(req); ++i)
    {
        req[i] = (uint8_t)(i ^ (i >> 8));
        resp[i] = (uint8_t)(i * 31 + 5);
    }
    /* maximal request */
    CHECK(send_msg(ch, CTAPHID_CMD_CBOR, req, CTAPHID_MAX_MSG) ==
          CTAPHID_EV_CBOR);
    CHECK(ctaphid_is_pending(&g_c));
    CHECK(ctaphid_request_cid(&g_c) == ch);
    got = ctaphid_request(&g_c, &len);
    CHECK(got != NULL && len == CTAPHID_MAX_MSG);
    CHECK(memcmp(got, req, len) == 0);
    expect_empty();

    /* too long a response is refused */
    CHECK(ctaphid_respond(&g_c, resp, CTAPHID_MAX_MSG + 1) == -1);
    CHECK(ctaphid_is_pending(&g_c));

    /* maximal response: 1 + 128 reports (seq 0..127) */
    CHECK(ctaphid_respond(&g_c, resp, CTAPHID_MAX_MSG) == 0);
    CHECK(!ctaphid_is_pending(&g_c));
    CHECK(ctaphid_respond(&g_c, resp, 1) == -1);
    while (g_c.tx_count > 0)
    {
        CHECK(ctaphid_pop_report(&g_c, r));
        ++reports;
        if (reports == 1)
        {
            CHECK(r[4] == (0x80 | CTAPHID_CMD_CBOR));
            CHECK(r[5] == (CTAPHID_MAX_MSG >> 8));
            CHECK(r[6] == (CTAPHID_MAX_MSG & 0xff));
            CHECK(rd32(r) == ch);
        }
        else
        {
            CHECK(r[4] == (uint8_t)((reports - 2) & 0x7f));
        }
    }
    CHECK(reports == 1 + (CTAPHID_MAX_MSG - 57 + 58) / 59);
    CHECK(reports == 129);

    /* the same again, reading it back through the reassembler */
    CHECK(send_msg(ch, CTAPHID_CMD_CBOR, req, 5) == CTAPHID_EV_CBOR);
    CHECK(ctaphid_respond(&g_c, resp, CTAPHID_MAX_MSG) == 0);
    n = recv_msg(&cid, &cmd, out, sizeof(out));
    CHECK(n == CTAPHID_MAX_MSG && cmd == CTAPHID_CMD_CBOR && cid == ch);
    CHECK(memcmp(out, resp, CTAPHID_MAX_MSG) == 0);
    expect_empty();
}

static void
test_errors(void)
{
    uint8_t data[200];
    uint8_t a[16] = { 0 };
    uint32_t ch;
    uint32_t ch2;

    memset(data, 0x55, sizeof(data));
    fresh();
    ch = alloc_cid();
    ch2 = alloc_cid();

    /* invalid commands */
    CHECK(send_msg(ch, CTAPHID_CMD_MSG, data, 10) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_CMD);
    CHECK(send_msg(ch, CTAPHID_CMD_WINK, data, 0) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_CMD);
    CHECK(send_msg(ch, CTAPHID_CMD_LOCK, data, 1) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_CMD);
    CHECK(send_msg(ch, 0x55, data, 1) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_CMD);

    /* the stray continuation packets of a rejected message are dropped */
    CHECK(send_init(ch, CTAPHID_CMD_MSG, 120, data, 57) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_CMD);
    CHECK(send_cont(ch, 0, data, 59) == CTAPHID_EV_NONE);
    CHECK(send_cont(ch, 1, data, 4) == CTAPHID_EV_NONE);
    expect_empty();

    /* invalid lengths */
    CHECK(send_init(ch, CTAPHID_CMD_CBOR, CTAPHID_MAX_MSG + 1, data, 57) ==
          CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_LEN);
    CHECK(send_init(ch, CTAPHID_CMD_PING, 0xffff, data, 57) ==
          CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_LEN);
    CHECK(send_msg(ch, CTAPHID_CMD_CBOR, data, 0) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_LEN);
    CHECK(send_msg(ch, CTAPHID_CMD_INIT, a, 0) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_LEN);
    CHECK(send_msg(ch, CTAPHID_CMD_INIT, a, 9) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_LEN);

    /* bad sequence: skipped, repeated */
    CHECK(send_init(ch, CTAPHID_CMD_PING, 150, data, 57) == CTAPHID_EV_NONE);
    CHECK(send_cont(ch, 1, data, 59) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_SEQ);
    CHECK(send_cont(ch, 0, data, 59) == CTAPHID_EV_NONE); /* now stray */
    expect_empty();
    CHECK(send_init(ch, CTAPHID_CMD_PING, 150, data, 57) == CTAPHID_EV_NONE);
    CHECK(send_cont(ch, 0, data, 59) == CTAPHID_EV_NONE);
    CHECK(send_cont(ch, 0, data, 59) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_SEQ);

    /* a new init packet while a continuation is expected */
    CHECK(send_init(ch, CTAPHID_CMD_PING, 150, data, 57) == CTAPHID_EV_NONE);
    CHECK(send_init(ch, CTAPHID_CMD_PING, 10, data, 10) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_INVALID_SEQ);
    expect_empty();

    /* the channel works afterwards */
    CHECK(send_msg(ch, CTAPHID_CMD_PING, data, 100) == CTAPHID_EV_NONE);
    CHECK(g_c.tx_count == 2);
    while (g_c.tx_count)
    {
        uint8_t r[64];

        CHECK(ctaphid_pop_report(&g_c, r));
    }

    /* busy: assembling on ch, packet on ch2 */
    CHECK(send_init(ch, CTAPHID_CMD_PING, 150, data, 57) == CTAPHID_EV_NONE);
    CHECK(send_msg(ch2, CTAPHID_CMD_PING, data, 5) == CTAPHID_EV_NONE);
    expect_error(ch2, CTAPHID_ERR_CHANNEL_BUSY);
    /* a continuation from the other channel is ignored */
    CHECK(send_cont(ch2, 0, data, 59) == CTAPHID_EV_NONE);
    expect_empty();
    /* channel allocation is still possible */
    (void)alloc_cid();
    /* and the transaction on ch completes */
    CHECK(send_cont(ch, 0, data, 59) == CTAPHID_EV_NONE);
    CHECK(send_cont(ch, 1, data, 34) == CTAPHID_EV_NONE);
    CHECK(g_c.tx_count == 3);
    while (g_c.tx_count)
    {
        uint8_t r[64];

        CHECK(ctaphid_pop_report(&g_c, r));
    }
}

static void
test_pending_busy_cancel(void)
{
    uint8_t cbor[4] = { 0x04, 0, 0, 0 };
    uint8_t data[16] = { 0 };
    uint8_t d[64];
    uint8_t cmd;
    uint32_t cid;
    uint32_t ch;
    uint32_t ch2;
    const uint8_t *got;
    size_t len;
    uint8_t cancel_resp = 0x2d;

    fresh();
    ch = alloc_cid();
    ch2 = alloc_cid();

    CHECK(send_msg(ch, CTAPHID_CMD_CBOR, cbor, 1) == CTAPHID_EV_CBOR);
    got = ctaphid_request(&g_c, &len);
    CHECK(len == 1 && got[0] == 0x04);

    /* other channel: busy; same channel other command: busy */
    CHECK(send_msg(ch2, CTAPHID_CMD_PING, data, 4) == CTAPHID_EV_NONE);
    expect_error(ch2, CTAPHID_ERR_CHANNEL_BUSY);
    CHECK(send_msg(ch2, CTAPHID_CMD_CBOR, cbor, 1) == CTAPHID_EV_NONE);
    expect_error(ch2, CTAPHID_ERR_CHANNEL_BUSY);
    CHECK(send_msg(ch, CTAPHID_CMD_PING, data, 4) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_CHANNEL_BUSY);
    CHECK(ctaphid_is_pending(&g_c));

    /* cancel from the other channel is ignored (it is busy) */
    CHECK(send_msg(ch2, CTAPHID_CMD_CANCEL, data, 0) == CTAPHID_EV_NONE);
    expect_error(ch2, CTAPHID_ERR_CHANNEL_BUSY);
    CHECK(ctaphid_is_pending(&g_c));

    /* cancel with a payload is not a cancel */
    CHECK(send_msg(ch, CTAPHID_CMD_CANCEL, data, 3) == CTAPHID_EV_NONE);
    CHECK(ctaphid_is_pending(&g_c));

    /* real cancel: event, then the caller answers the original request */
    CHECK(send_msg(ch, CTAPHID_CMD_CANCEL, data, 0) == CTAPHID_EV_CANCEL);
    CHECK(ctaphid_is_pending(&g_c));
    expect_empty();
    CHECK(ctaphid_respond(&g_c, &cancel_resp, 1) == 0);
    CHECK(recv_msg(&cid, &cmd, d, sizeof(d)) == 1);
    CHECK(cid == ch && cmd == CTAPHID_CMD_CBOR && d[0] == 0x2d);

    /* cancel when nothing is pending: ignored, no answer */
    CHECK(send_msg(ch, CTAPHID_CMD_CANCEL, data, 0) == CTAPHID_EV_NONE);
    expect_empty();

    /* resync (INIT on the pending channel) abandons the request */
    CHECK(send_msg(ch, CTAPHID_CMD_CBOR, cbor, 1) == CTAPHID_EV_CBOR);
    CHECK(send_msg(ch, CTAPHID_CMD_INIT, data, 8) == CTAPHID_EV_CANCEL);
    CHECK(!ctaphid_is_pending(&g_c));
    CHECK(recv_msg(&cid, &cmd, d, sizeof(d)) == 17);
    CHECK(cmd == CTAPHID_CMD_INIT);
    CHECK(ctaphid_respond(&g_c, &cancel_resp, 1) == -1);

    /* abort drops silently */
    CHECK(send_msg(ch, CTAPHID_CMD_CBOR, cbor, 1) == CTAPHID_EV_CBOR);
    ctaphid_abort(&g_c);
    CHECK(!ctaphid_is_pending(&g_c));
    expect_empty();
}

static void
test_timers(void)
{
    uint8_t data[200] = { 0 };
    uint8_t cbor[1] = { 0x04 };
    uint8_t d[64];
    uint8_t cmd;
    uint32_t cid;
    uint32_t ch;
    int k;

    fresh();
    ch = alloc_cid();
    CHECK(ctaphid_timeout_ms(&g_c, g_now) == -1);

    /* message timeout */
    CHECK(send_init(ch, CTAPHID_CMD_PING, 150, data, 57) == CTAPHID_EV_NONE);
    CHECK(ctaphid_timeout_ms(&g_c, g_now) == CTAPHID_RX_TIMEOUT_MS);
    ctaphid_tick(&g_c, g_now + 499);
    expect_empty();
    ctaphid_tick(&g_c, g_now + 500);
    expect_error(ch, CTAPHID_ERR_MSG_TIMEOUT);
    CHECK(ctaphid_timeout_ms(&g_c, g_now + 500) == -1);
    /* late continuation is a stray */
    CHECK(send_cont(ch, 0, data, 59) == CTAPHID_EV_NONE);
    expect_empty();

    /* timeout noticed on input */
    CHECK(send_init(ch, CTAPHID_CMD_PING, 150, data, 57) == CTAPHID_EV_NONE);
    g_now += 600;
    CHECK(send_cont(ch, 0, data, 59) == CTAPHID_EV_NONE);
    expect_error(ch, CTAPHID_ERR_MSG_TIMEOUT);

    /* keepalives while pending */
    CHECK(send_msg(ch, CTAPHID_CMD_CBOR, cbor, 1) == CTAPHID_EV_CBOR);
    CHECK(ctaphid_timeout_ms(&g_c, g_now) == CTAPHID_KEEPALIVE_MS);
    ctaphid_tick(&g_c, g_now + 99);
    expect_empty();
    for (k = 1; k <= 3; ++k)
    {
        g_now += 100;
        ctaphid_tick(&g_c, g_now);
        CHECK(recv_msg(&cid, &cmd, d, sizeof(d)) == 1);
        CHECK(cid == ch && cmd == CTAPHID_CMD_KEEPALIVE);
        CHECK(d[0] == CTAPHID_KEEPALIVE_UPNEEDED);
        expect_empty();
    }
    /* no keepalive after the response */
    d[0] = 0;
    CHECK(ctaphid_respond(&g_c, d, 1) == 0);
    CHECK(recv_msg(&cid, &cmd, d, sizeof(d)) == 1);
    CHECK(cmd == CTAPHID_CMD_CBOR);
    g_now += 1000;
    ctaphid_tick(&g_c, g_now);
    expect_empty();
}

static void
test_reset(void)
{
    uint8_t cbor[1] = { 0x04 };
    uint32_t ch;

    fresh();
    ch = alloc_cid();
    CHECK(send_msg(ch, CTAPHID_CMD_CBOR, cbor, 1) == CTAPHID_EV_CBOR);
    ctaphid_reset(&g_c);
    CHECK(!ctaphid_is_pending(&g_c));
    expect_empty();
    /* allocated channels survive */
    CHECK(send_msg(ch, CTAPHID_CMD_CBOR, cbor, 1) == CTAPHID_EV_CBOR);
}

static void
test_cid_table(void)
{
    uint32_t first;
    uint32_t c;
    int i;
    uint8_t cbor[1] = { 0x04 };

    ctaphid_init(&g_c, 0xfffffffe); /* wraps through 0 and broadcast */
    first = alloc_cid();
    CHECK(first == 0xfffffffe);
    c = alloc_cid();
    CHECK(c == 1);
    for (i = 0; i < CTAPHID_NUM_CIDS; ++i)
    {
        c = alloc_cid();
        CHECK(c != 0 && c != CTAPHID_BROADCAST_CID);
    }
    /* the oldest channel was evicted */
    CHECK(send_msg(first, CTAPHID_CMD_CBOR, cbor, 1) == CTAPHID_EV_NONE);
    expect_error(first, CTAPHID_ERR_INVALID_CHANNEL);
    CHECK(send_msg(c, CTAPHID_CMD_CBOR, cbor, 1) == CTAPHID_EV_CBOR);
}

/* random reports must never break the invariants or crash */
static void
test_fuzz(void)
{
    uint8_t r[64];
    uint8_t out[64];
    uint32_t chans[3];
    unsigned int seed = 12345;
    long iter;
    int i;
    int k;

    fresh();
    for (i = 0; i < 3; ++i)
    {
        chans[i] = alloc_cid();
    }
    for (iter = 0; iter < 2000000; ++iter)
    {
        seed = seed * 1103515245u + 12345u;
        memset(r, 0, sizeof(r));
        for (k = 0; k < 64; ++k)
        {
            seed = seed * 1103515245u + 12345u;
            r[k] = (uint8_t)(seed >> 16);
        }
        seed = seed * 1103515245u + 12345u;
        switch ((seed >> 16) % 6)
        {
            case 0:
                be32(r, chans[(seed >> 20) % 3]);
                break;
            case 1:
                be32(r, CTAPHID_BROADCAST_CID);
                break;
            case 2:
                be32(r, chans[(seed >> 20) % 3]);
                r[4] = (uint8_t)(0x80 | CTAPHID_CMD_CBOR);
                r[5] = 0;
                r[6] = (uint8_t)(1 + (seed >> 24) % 200);
                break;
            case 3:
                be32(r, chans[(seed >> 20) % 3]);
                r[4] = (uint8_t)((seed >> 24) % 4);
                break;
            default:
                break;
        }
        g_now += (seed >> 8) % 300;
        switch (ctaphid_input(&g_c, r, g_now))
        {
            case CTAPHID_EV_CBOR:
            {
                size_t len;

                CHECK(ctaphid_request(&g_c, &len) != NULL);
                CHECK(len >= 1 && len <= CTAPHID_MAX_MSG);
                if (seed & 1)
                {
                    uint8_t st = 0;

                    CHECK(ctaphid_respond(&g_c, &st, 1) == 0);
                }
                break;
            }
            case CTAPHID_EV_CANCEL:
                break;
            default:
                break;
        }
        if (seed & 2)
        {
            ctaphid_tick(&g_c, g_now);
        }
        while (g_c.tx_count > 0 && (seed & 4))
        {
            CHECK(ctaphid_pop_report(&g_c, out));
        }
        CHECK(g_c.tx_count <= CTAPHID_TXQ_SIZE);
        CHECK(g_c.got <= g_c.bcnt || g_c.state == CTAPHID_ST_IDLE);
    }
}

int
main(void)
{
    test_init();
    test_ping_long();
    test_cbor_roundtrip();
    test_errors();
    test_pending_busy_cancel();
    test_timers();
    test_reset();
    test_cid_table();
    test_fuzz();
    printf("test_ctaphid: all %d checks passed\n", g_checks);
    return 0;
}
