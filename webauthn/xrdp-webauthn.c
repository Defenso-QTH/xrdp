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
 * xrdp-webauthn: per-session WebAuthn redirection agent.
 *
 * Speaks CTAPHID to the virtual FIDO device created by xrdp-webauthnd for
 * this user and forwards CTAP2 makeCredential / getAssertion requests to the
 * RDP client over the "WebAuthN_Channel" dynamic virtual channel
 * (MS-RDPEWA). All parsing of data coming from the device and from the
 * client happens here, in a Capsicum sandbox.
 *
 * Structure: the worker child connects to the daemon, which creates the
 * device, enters capability mode and serves the device for as long as the
 * session lasts. The supervisor restarts it if it fails, follows the client
 * connection state and opens the channel each time a client connects
 * (xrdpapi connects by path, which capability mode forbids); it passes the
 * channel to the worker over a socket pair.
 *
 * The device stays in place while no client is connected: browsers look for
 * a device when a request starts and are not told about a cuse device that
 * appears later. A request made while no client is connected waits for the
 * next one, and a request that was out at a client that went away is sent
 * again to the next one.
 */

#if defined(HAVE_CONFIG_H)
#include "config_ac.h"
#endif

#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "xrdpapi.h"
#include "channel_defs.h"
#include "ctaphid.h"
#include "rdpewa.h"
#include "webauthn_proto.h"

#define DEFAULT_SOCKET_PATH WA_DEFAULT_SOCKET
#define CHANNEL_NAME "WebAuthN_Channel"
#define PROBE_TIMEOUT_MS 5000
#define HELLO_TIMEOUT_MS 5000
#define RESTART_DELAY_MS 5000       /* worker restart, channel reopening */
#define OPEN_RETRY_MS 1000          /* channel not open yet after connect */
#define REQUEST_TIMEOUT_MS 120000   /* sent to the client */
#define REQUEST_SLACK_MS 5000       /* extra wait for the reply */
#define AMBIGUITY_WAIT_MS 50
#define STALE_GIVEUP_MS 30000       /* wait for a cancelled request */

/* control messages, supervisor -> worker */
#define CTL_CHANNEL 'C'             /* a new channel, its descriptor attached */
#define CTL_DISCONNECTED 'D'        /* the client went away */
/* worker -> supervisor */
#define CTL_LOST 'L'                /* the channel failed: open another */

struct agent
{
    /* configuration */
    const char *socket_path;
    const char *dvc_path;       /* -x: unix socket standing in for the DVC */
    int debug;
    int allow_unsandboxed;

    /* descriptors */
    int dvc_fd;                 /* channel, -1 while there is none */
    int dae_fd;
    int ctl_fd;                 /* worker <-> supervisor, -1 with -f */

    /* channel state */
    enum
    {
        CH_NONE,                /* no channel */
        CH_PROBING,             /* API version request out */
        CH_READY
    } ch;
    uint64_t probe_deadline;

    /* protocol state */
    struct ctaphid hid;
    struct rdpewa_reasm reasm;
    int pend_active;            /* a CTAP request is out at the client */
    int queued;                 /* host request waiting for the client */
    uint64_t queued_deadline;
    uint8_t pend_txid[16];
    uint64_t pend_deadline;
    unsigned int cmd5_out;      /* command 5 requests without reply: 0/1 */
    int stale;                  /* ... and it was cancelled */
    uint64_t stale_deadline;
    unsigned int cancel_out;    /* command 7 requests without reply yet */

    /* bytes received from the daemon, not yet a whole message */
    uint8_t inbuf[256];
    size_t inlen;

    /* a report that could not be sent to the daemon yet */
    struct wa_msg_report held;
    int have_held;
};

static struct agent g_agent;
static struct rdpewa_request g_req;
static struct rdpewa_reply g_reply;
static uint8_t g_wire[RDPEWA_MAX_REQUEST];

static int g_syslog_fd = -1;
static volatile sig_atomic_t g_term;
static volatile pid_t g_child;

/*****************************************************************************/
static void
logmsg(int level, const char *fmt, ...)
{
    va_list ap;
    char line[512];
    size_t n;

    va_start(ap, fmt);
    vsnprintf(line, sizeof(line) - 1, fmt, ap);
    va_end(ap);
    syslog(level, "%s", line);
    if (g_agent.debug)
    {
        ssize_t rv;

        n = strlen(line);
        line[n++] = '\n';
        rv = write(STDERR_FILENO, line, n);
        (void)rv;
    }
}

#define LOG_DBG(...) \
    do \
    { \
        if (g_agent.debug) \
        { \
            logmsg(LOG_DEBUG, __VA_ARGS__); \
        } \
    } \
    while (0)

/*****************************************************************************/
static uint64_t
now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/*****************************************************************************/
/* Channel I/O. The channel is a stream socket: from xrdpapi, which only
 * reads and writes it after the open, or the -x socket. */

/* Returns bytes read, 0 if nothing is available, -1 if the channel is gone */
static int
dvc_read(struct agent *a, uint8_t *buf, size_t size)
{
    ssize_t n = recv(a->dvc_fd, buf, size, 0);

    if (n > 0)
    {
        return (int)n;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
    {
        return 0;
    }
    return -1;
}

/*****************************************************************************/
/* Writes everything or fails. The fd is non-blocking: wait for room. */
static int
dvc_write(struct agent *a, const uint8_t *buf, size_t len)
{
    size_t done = 0;
    uint64_t deadline = now_ms() + 10000;

    while (done < len)
    {
        struct pollfd pfd;
        ssize_t n;
        int rv;

        n = send(a->dvc_fd, buf + done, len - done, MSG_NOSIGNAL);
        if (n > 0)
        {
            done += (size_t)n;
        }
        else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK &&
                 errno != EINTR)
        {
            return -1;
        }
        if (done < len)
        {
            uint64_t t = now_ms();

            if (t >= deadline)
            {
                return -1;
            }
            pfd.fd = a->dvc_fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            rv = poll(&pfd, 1, (int)(deadline - t));
            if (rv < 0 && errno != EINTR)
            {
                return -1;
            }
        }
    }
    return 0;
}

/*****************************************************************************/
/* Open the channel, unsandboxed. Returns its descriptor, or -1. */
static int
channel_open(struct agent *a, int quiet)
{
    int fd;

    if (a->dvc_path != NULL)
    {
        struct sockaddr_un sa;

        if (strlen(a->dvc_path) >= sizeof(sa.sun_path))
        {
            logmsg(LOG_ERR, "-x path too long");
            return -1;
        }
        fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0)
        {
            return -1;
        }
        memset(&sa, 0, sizeof(sa));
        sa.sun_family = AF_UNIX;
        strcpy(sa.sun_path, a->dvc_path);
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
        {
            if (!quiet)
            {
                logmsg(LOG_ERR, "cannot connect to %s: %s", a->dvc_path,
                       strerror(errno));
            }
            close(fd);
            return -1;
        }
    }
    else
    {
        void *wts;
        void *info = NULL;
        unsigned int info_len = 0;

        wts = WTSVirtualChannelOpenEx(WTS_CURRENT_SESSION, CHANNEL_NAME,
                                      WTS_CHANNEL_OPTION_DYNAMIC);
        if (wts == NULL)
        {
            if (!quiet)
            {
                logmsg(LOG_ERR, "cannot open channel %s", CHANNEL_NAME);
            }
            return -1;
        }
        fd = -1;
        if (WTSVirtualChannelQuery(wts, WTSVirtualFileHandle, &info,
                                   &info_len) &&
                info != NULL && info_len == sizeof(int))
        {
            int wfd;

            memcpy(&wfd, info, sizeof(int));
            fd = dup(wfd);
        }
        WTSFreeMemory(info);
        /* closes the handle's own descriptor only */
        WTSVirtualChannelClose(wts);
        if (fd < 0)
        {
            logmsg(LOG_ERR, "cannot get the channel descriptor");
            return -1;
        }
    }
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0)
    {
        close(fd);
        return -1;
    }
    return fd;
}

/*****************************************************************************/
/* Control messages between the supervisor and the worker */
static int
ctl_send(int sock, uint8_t msg, int fd)
{
    struct msghdr mh;
    struct iovec iov;
    union
    {
        struct cmsghdr hdr;
        char buf[CMSG_SPACE(sizeof(int))];
    } cm;

    memset(&mh, 0, sizeof(mh));
    iov.iov_base = &msg;
    iov.iov_len = 1;
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    if (fd >= 0)
    {
        struct cmsghdr *c;

        memset(&cm, 0, sizeof(cm));
        mh.msg_control = cm.buf;
        mh.msg_controllen = sizeof(cm.buf);
        c = CMSG_FIRSTHDR(&mh);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &fd, sizeof(int));
    }
    return sendmsg(sock, &mh, MSG_NOSIGNAL) == 1 ? 0 : -1;
}

/* Returns the message, 0 at EOF or on error, -1 if there is none yet; *fd
 * gets a descriptor that came with it, or -1 */
static int
ctl_recv(int sock, int *fd)
{
    struct msghdr mh;
    struct iovec iov;
    struct cmsghdr *c;
    uint8_t msg;
    ssize_t n;
    union
    {
        struct cmsghdr hdr;
        char buf[CMSG_SPACE(sizeof(int))];
    } cm;

    *fd = -1;
    memset(&mh, 0, sizeof(mh));
    iov.iov_base = &msg;
    iov.iov_len = 1;
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    mh.msg_control = cm.buf;
    mh.msg_controllen = sizeof(cm.buf);
    n = recvmsg(sock, &mh, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
    {
        return -1;
    }
    for (c = CMSG_FIRSTHDR(&mh); n > 0 && c != NULL; c = CMSG_NXTHDR(&mh, c))
    {
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS &&
                c->cmsg_len == CMSG_LEN(sizeof(int)))
        {
            memcpy(fd, CMSG_DATA(c), sizeof(int));
        }
    }
    if (n != 1 || (mh.msg_flags & MSG_CTRUNC))
    {
        if (*fd >= 0)
        {
            close(*fd);
            *fd = -1;
        }
        return 0;
    }
    return msg;
}

/*****************************************************************************/
/* The channel failed or the client went away. A request out at the client
 * is sent again to the next one. Tells the supervisor if notify is set. */
static void
channel_drop(struct agent *a, int notify)
{
    int had = a->dvc_fd >= 0;

    if (had)
    {
        close(a->dvc_fd);
        a->dvc_fd = -1;
    }
    a->ch = CH_NONE;
    rdpewa_reasm_init(&a->reasm);
    a->cmd5_out = 0;
    a->cancel_out = 0;
    a->stale = 0;
    if (a->pend_active)
    {
        a->pend_active = 0;
        a->queued = 1;
        a->queued_deadline = now_ms() + REQUEST_TIMEOUT_MS;
    }
    if (had && a->queued)
    {
        LOG_DBG("request held until a client is connected");
    }
    if (notify && a->ctl_fd >= 0)
    {
        ctl_send(a->ctl_fd, CTL_LOST, -1);
    }
}

/*****************************************************************************/
/* Send an encoded request for the given command. Returns -1 if the channel
 * failed (and is dropped), -2 if the request cannot be encoded. */
static int
send_request(struct agent *a, const struct rdpewa_request *req)
{
    int n = rdpewa_encode_request(req, g_wire, sizeof(g_wire));

    if (n < 0)
    {
        logmsg(LOG_ERR, "cannot encode request");
        return -2;
    }
    if (dvc_write(a, g_wire, (size_t)n) != 0)
    {
        logmsg(LOG_NOTICE, "cannot write to the channel");
        channel_drop(a, 1);
        return -1;
    }
    return 0;
}

/*****************************************************************************/
/* A new channel: ask the client for its API version. No valid answer means
 * no WebAuthn on this client. */
static void
channel_attach(struct agent *a, int fd, uint64_t now)
{
    cap_rights_t r;

    channel_drop(a, 0);
    cap_rights_init(&r, CAP_READ, CAP_WRITE, CAP_EVENT);
    if (cap_rights_limit(fd, &r) < 0 &&
            !(errno == ENOSYS && a->allow_unsandboxed))
    {
        logmsg(LOG_ERR, "cap_rights_limit(channel): %s", strerror(errno));
        close(fd);
        return;
    }
    a->dvc_fd = fd;
    memset(&g_req, 0, sizeof(g_req));
    g_req.command = RDPEWA_CMD_API_VERSION;
    if (send_request(a, &g_req) != 0)
    {
        return;
    }
    a->ch = CH_PROBING;
    a->probe_deadline = now + PROBE_TIMEOUT_MS;
}

/*****************************************************************************/
/* Connect to the daemon and wait for its HELLO */
static int
daemon_connect(struct agent *a)
{
    struct sockaddr_un sa;
    struct wa_msg_hello hello;
    struct pollfd pfd;
    ssize_t n;
    int fd;

    if (strlen(a->socket_path) >= sizeof(sa.sun_path))
    {
        logmsg(LOG_ERR, "socket path too long");
        return -1;
    }
    fd = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (fd < 0)
    {
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    strcpy(sa.sun_path, a->socket_path);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
    {
        logmsg(LOG_ERR, "cannot connect to %s: %s", a->socket_path,
               strerror(errno));
        close(fd);
        return -1;
    }
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, HELLO_TIMEOUT_MS) <= 0)
    {
        logmsg(LOG_ERR, "no HELLO from the daemon");
        close(fd);
        return -1;
    }
    /* exactly one HELLO: do not swallow what follows it */
    n = recv(fd, &hello, sizeof(hello), 0);
    if (n != (ssize_t)sizeof(hello) || hello.type != WA_MSG_HELLO ||
            hello.version != WA_PROTO_VERSION ||
            memchr(hello.devname, 0, sizeof(hello.devname)) == NULL)
    {
        logmsg(LOG_ERR, "bad HELLO from the daemon (%zd bytes)", n);
        close(fd);
        return -1;
    }
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0)
    {
        close(fd);
        return -1;
    }
    a->dae_fd = fd;
    logmsg(LOG_INFO, "virtual FIDO device /dev/%s", hello.devname);
    return 0;
}

/*****************************************************************************/
/* Capsicum: limit every descriptor, then enter capability mode */
static int
sandbox(struct agent *a)
{
    cap_rights_t rio;
    cap_rights_t rnone;
    cap_rights_t rerr;
    cap_rights_t rsys;
    int maxfd = getdtablesize();
    unsigned int mode = 0;
    int fd;

    /* the daemon, the channel (-f) and the supervisor */
    cap_rights_init(&rio, CAP_READ, CAP_WRITE, CAP_EVENT);
    cap_rights_init(&rnone);
    cap_rights_init(&rerr, CAP_WRITE);
    cap_rights_init(&rsys, CAP_WRITE);

    if (maxfd > 4096)
    {
        maxfd = 4096;
    }
    for (fd = 0; fd < maxfd; ++fd)
    {
        const cap_rights_t *r;

        if (fcntl(fd, F_GETFD) < 0)
        {
            continue;
        }
        if (fd == a->dvc_fd || fd == a->dae_fd || fd == a->ctl_fd)
        {
            r = &rio;
        }
        else if (fd == STDERR_FILENO)
        {
            r = &rerr;
        }
        else if (fd == g_syslog_fd)
        {
            r = &rsys;
        }
        else
        {
            r = &rnone;
        }
        if (cap_rights_limit(fd, r) < 0)
        {
            if (errno == ENOSYS && a->allow_unsandboxed)
            {
                continue;
            }
            logmsg(LOG_ERR, "cap_rights_limit(%d): %s", fd, strerror(errno));
            return -1;
        }
    }
    if (cap_enter() < 0)
    {
        if (errno == ENOSYS && a->allow_unsandboxed)
        {
            logmsg(LOG_WARNING, "capability mode not available, running "
                   "UNSANDBOXED (-U)");
            return 0;
        }
        logmsg(LOG_ERR, "cap_enter: %s", strerror(errno));
        return -1;
    }
    if (cap_getmode(&mode) < 0 || mode != 1)
    {
        logmsg(LOG_ERR, "not in capability mode after cap_enter");
        return -1;
    }
    logmsg(LOG_NOTICE, "capability mode: cap_getmode() = %u", mode);
    if (a->debug)
    {
        int t = open("/etc/passwd", O_RDONLY);

        logmsg(LOG_DEBUG, "sandbox check: open(/etc/passwd) = %d, "
               "errno %d (%s)", t, errno, strerror(errno));
        if (t >= 0)
        {
            return -1;
        }
    }
    return 0;
}

/*****************************************************************************/
static int
daemon_flush(struct agent *a)
{
    for (;;)
    {
        ssize_t n;

        if (!a->have_held)
        {
            if (!ctaphid_pop_report(&a->hid, a->held.data))
            {
                return 0;
            }
            a->held.type = WA_MSG_INPUT;
            a->have_held = 1;
        }
        n = send(a->dae_fd, &a->held, sizeof(a->held),
                 MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n == (ssize_t)sizeof(a->held))
        {
            a->have_held = 0;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK ||
                      errno == ENOBUFS || errno == EINTR))
        {
            return 0;
        }
        logmsg(LOG_ERR, "send to the daemon failed: %s", strerror(errno));
        return -1;
    }
}

/*****************************************************************************/
static void
respond_status(struct agent *a, uint8_t status)
{
    ctaphid_respond(&a->hid, &status, 1);
}

/*****************************************************************************/
/* The pending CTAP request is over for the host. If it is out at the client,
 * tell the client to drop it; its reply (if any) has to be ignored, and no
 * other command 5 is sent before that reply arrived (or we gave up). */
static int
abandon_request(struct agent *a, uint64_t now)
{
    a->queued = 0;
    if (!a->pend_active)
    {
        return 0;
    }
    a->pend_active = 0;
    a->stale = 1;
    a->stale_deadline = now + STALE_GIVEUP_MS;
    memset(&g_req, 0, sizeof(g_req));
    g_req.command = RDPEWA_CMD_CANCEL;
    g_req.has_txid = 1;
    memcpy(g_req.txid, a->pend_txid, 16);
    if (send_request(a, &g_req) == 0)
    {
        a->cancel_out++;
    }
    return 0;
}

/*****************************************************************************/
/* Send the queued host request if a client is there and has no command 5
 * outstanding */
static int
try_send(struct agent *a, uint64_t now)
{
    size_t len;
    const uint8_t *req;
    int rv;

    if (!a->queued || a->ch != CH_READY || a->cmd5_out > 0)
    {
        return 0;
    }
    req = ctaphid_request(&a->hid, &len);
    a->queued = 0;
    if (req == NULL || len < 1)
    {
        return 0;
    }
    memset(&g_req, 0, sizeof(g_req));
    if (rdpewa_extract_rpid(req, len, g_req.rpid, sizeof(g_req.rpid)) < 0)
    {
        respond_status(a, CTAP2_ERR_INVALID_CBOR);
        return 0;
    }
    g_req.command = RDPEWA_CMD_WEBAUTHN;
    g_req.has_rpid = 1;
    g_req.has_timeout = 1;
    g_req.timeout = REQUEST_TIMEOUT_MS;
    g_req.has_flags = 1;
    g_req.flags = 0;
    g_req.has_txid = 1;
    arc4random_buf(g_req.txid, sizeof(g_req.txid));
    memcpy(g_req.request, req, len);
    g_req.request_len = len;
    LOG_DBG("forwarding CTAP command 0x%02x (%zu bytes) for %s", req[0], len,
            g_req.rpid);
    rv = send_request(a, &g_req);
    if (rv == -1)
    {
        /* the channel is gone: wait for the next one */
        a->queued = 1;
        return 0;
    }
    if (rv != 0)
    {
        respond_status(a, CTAP1_ERR_OTHER);
        return 0;
    }
    memcpy(a->pend_txid, g_req.txid, 16);
    a->pend_active = 1;
    a->cmd5_out = 1;
    a->pend_deadline = now + REQUEST_TIMEOUT_MS + REQUEST_SLACK_MS;
    return 0;
}

/*****************************************************************************/
/* A CBOR request from the host. Returns -1 if the channel failed. */
static int
handle_request(struct agent *a, uint64_t now)
{
    size_t len;
    const uint8_t *req = ctaphid_request(&a->hid, &len);
    uint8_t info[64];
    int n;

    if (req == NULL || len < 1)
    {
        return 0;
    }
    switch (req[0])
    {
        case RDPEWA_CTAP_GET_INFO:
            n = rdpewa_getinfo_response(info, sizeof(info));
            if (len != 1 || n < 0)
            {
                respond_status(a, 0x03); /* CTAP1_ERR_INVALID_LENGTH */
            }
            else
            {
                ctaphid_respond(&a->hid, info, (size_t)n);
            }
            return 0;

        case RDPEWA_CTAP_MAKE_CREDENTIAL:
        case RDPEWA_CTAP_GET_ASSERTION:
            break;

        case RDPEWA_CTAP_GET_NEXT_ASSERTION:
            respond_status(a, CTAP2_ERR_NOT_ALLOWED);
            return 0;

        default:
            respond_status(a, CTAP1_ERR_INVALID_COMMAND);
            return 0;
    }

    if (a->ch != CH_READY)
    {
        LOG_DBG("no client, request held until one is connected");
    }
    else if (a->cmd5_out > 0)
    {
        LOG_DBG("client still busy with a cancelled request, request "
                "queued");
    }
    a->queued = 1;
    a->queued_deadline = now + REQUEST_TIMEOUT_MS;
    return try_send(a, now);
}

/*****************************************************************************/
static int
process_hid_event(struct agent *a, enum ctaphid_event ev, uint64_t now)
{
    int rv = 0;

    if (ev == CTAPHID_EV_CBOR)
    {
        rv = handle_request(a, now);
    }
    else if (ev == CTAPHID_EV_CANCEL)
    {
        LOG_DBG("CTAPHID cancel");
        respond_status(a, CTAP2_ERR_KEEPALIVE_CANCEL);
        rv = abandon_request(a, now);
    }
    return rv;
}

/*****************************************************************************/
/* Handle one complete message of the daemon. Returns -1 to stop serving. */
static int
daemon_message(struct agent *a, const uint8_t *msg, uint64_t now)
{
    if (msg[0] == WA_MSG_OUTPUT)
    {
        enum ctaphid_event ev = ctaphid_input(&a->hid, msg + 1, now);

        return process_hid_event(a, ev, now);
    }

    LOG_DBG("device %s", msg[0] == WA_MSG_OPENED ? "opened" : "closed");
    /* a new or gone host: nothing it started is wanted anymore */
    ctaphid_reset(&a->hid);
    a->have_held = 0;
    return abandon_request(a, now);
}

/*****************************************************************************/
/* Data from the daemon. Returns -1 to stop serving.
 *
 * The messages are parsed as a self-delimiting byte stream: the socket is
 * SOCK_SEQPACKET, but the FreeBSD 15.1 kernel in use merges queued records
 * on a large enough read, so record boundaries cannot be relied upon. */
static int
daemon_input(struct agent *a, uint64_t now)
{
    for (;;)
    {
        ssize_t n;
        size_t off = 0;

        n = recv(a->dae_fd, a->inbuf + a->inlen, sizeof(a->inbuf) - a->inlen,
                 MSG_DONTWAIT);
        if (n < 0)
        {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
            {
                return 0;
            }
            logmsg(LOG_ERR, "recv from the daemon: %s", strerror(errno));
            return -1;
        }
        if (n == 0)
        {
            logmsg(LOG_INFO, "daemon closed the connection");
            return -1;
        }
        a->inlen += (size_t)n;

        while (off < a->inlen)
        {
            size_t need;

            switch (a->inbuf[off])
            {
                case WA_MSG_OUTPUT:
                    need = sizeof(struct wa_msg_report);
                    break;
                case WA_MSG_OPENED:
                case WA_MSG_CLOSED:
                    need = sizeof(struct wa_msg_event);
                    break;
                default:
                    logmsg(LOG_ERR, "protocol error from the daemon "
                           "(type %u)", (unsigned int)a->inbuf[off]);
                    return -1;
            }
            if (a->inlen - off < need)
            {
                break;
            }
            if (daemon_message(a, a->inbuf + off, now) != 0)
            {
                return -1;
            }
            off += need;
        }
        memmove(a->inbuf, a->inbuf + off, a->inlen - off);
        a->inlen -= off;
    }
}

/*****************************************************************************/
static void
deliver_reply(struct agent *a, const struct rdpewa_reply *r)
{
    /* Not CTAP2_ERR_OPERATION_DENIED: with the built-in user verification
     * that getInfo advertises, it means that the verification failed, and
     * the browser sends the request again, asking the user for the PIN on
     * the client again, for example after a click on cancel there */
    if (r->hresult < 0)
    {
        LOG_DBG("client reports failure 0x%08x", (unsigned int)r->hresult);
        respond_status(a, CTAP2_ERR_KEEPALIVE_CANCEL);
    }
    else if (!r->has_response || r->too_long)
    {
        logmsg(LOG_WARNING, "reply without a usable response");
        respond_status(a, CTAP1_ERR_OTHER);
    }
    else
    {
        LOG_DBG("client reply, %zu bytes, CTAP status 0x%02x",
                r->response_len, r->response[0]);
        ctaphid_respond(&a->hid, r->response, r->response_len);
    }
}

/*****************************************************************************/
/* The answer to the API version probe */
static void
probe_reply(struct agent *a, const struct rdpewa_reply *r, uint64_t now)
{
    if (r->hresult < 0)
    {
        logmsg(LOG_NOTICE, "client refused the probe: 0x%08x",
               (unsigned int)r->hresult);
        channel_drop(a, 1);
        return;
    }
    logmsg(LOG_INFO, "client WebAuthn API version %u",
           (unsigned int)r->value);
    a->ch = CH_READY;
    try_send(a, now);
}

/*****************************************************************************/
/* Extract and dispatch complete replies */
static void
process_replies(struct agent *a, int idle)
{
    while (a->ch != CH_NONE)
    {
        unsigned int kinds = 0;
        int rv;

        if (a->ch == CH_PROBING)
        {
            kinds |= RDPEWA_KIND_U32;
        }
        if (a->cmd5_out > 0)
        {
            kinds |= RDPEWA_KIND_WEBAUTHN;
        }
        if (a->cancel_out > 0)
        {
            kinds |= RDPEWA_KIND_HRESULT;
        }
        if (kinds == 0)
        {
            if (a->reasm.len > a->reasm.consumed)
            {
                logmsg(LOG_ERR, "unexpected data from the client");
                channel_drop(a, 1);
            }
            return;
        }
        rv = rdpewa_reasm_next(&a->reasm, kinds, idle, &g_reply);
        if (rv < 0)
        {
            logmsg(LOG_ERR, "malformed data from the client");
            channel_drop(a, 1);
            return;
        }
        if (rv == 0)
        {
            return;
        }
        if (g_reply.kind == RDPEWA_KIND_U32)
        {
            probe_reply(a, &g_reply, now_ms());
        }
        else if (g_reply.kind == RDPEWA_KIND_HRESULT)
        {
            a->cancel_out--;
        }
        else
        {
            a->cmd5_out = 0;
            if (a->stale)
            {
                a->stale = 0;
                LOG_DBG("dropping the reply of a cancelled request");
                try_send(a, now_ms());
            }
            else if (a->pend_active)
            {
                a->pend_active = 0;
                deliver_reply(a, &g_reply);
            }
            else
            {
                LOG_DBG("dropping an unwanted reply");
            }
        }
    }
}

/*****************************************************************************/
static void
dvc_input(struct agent *a)
{
    uint8_t buf[2048];
    int n;
    int rounds;

    for (rounds = 0; rounds < 16; ++rounds)
    {
        n = dvc_read(a, buf, sizeof(buf));
        if (n < 0)
        {
            logmsg(LOG_INFO, "channel closed by the client side");
            channel_drop(a, 1);
            return;
        }
        if (n == 0)
        {
            break;
        }
        if (rdpewa_reasm_feed(&a->reasm, buf, (size_t)n) != 0)
        {
            logmsg(LOG_ERR, "reply too large");
            channel_drop(a, 1);
            return;
        }
    }
    process_replies(a, 0);
}

/*****************************************************************************/
/* A message from the supervisor. Returns -1 to stop serving. */
static int
ctl_input(struct agent *a, uint64_t now)
{
    for (;;)
    {
        int fd;
        int msg = ctl_recv(a->ctl_fd, &fd);

        if (msg < 0)
        {
            return 0;
        }
        if (msg == 0)
        {
            logmsg(LOG_INFO, "supervisor gone");
            return -1;
        }
        if (msg == CTL_CHANNEL && fd >= 0)
        {
            LOG_DBG("new channel");
            channel_attach(a, fd, now);
            continue;
        }
        if (fd >= 0)
        {
            close(fd);
        }
        if (msg == CTL_DISCONNECTED)
        {
            logmsg(LOG_NOTICE, "client disconnected");
            channel_drop(a, 0);
        }
    }
}

/*****************************************************************************/
static void
min_timeout(int *timeout, uint64_t deadline, uint64_t now)
{
    int t = deadline <= now ? 0 : (int)(deadline - now);

    if (*timeout < 0 || t < *timeout)
    {
        *timeout = t;
    }
}

/*****************************************************************************/
static int
serve(struct agent *a)
{
    ctaphid_init(&a->hid, arc4random());

    for (;;)
    {
        struct pollfd pfd[3];
        uint64_t now = now_ms();
        int timeout = ctaphid_timeout_ms(&a->hid, now);
        int rv;

        if (a->pend_active)
        {
            min_timeout(&timeout, a->pend_deadline, now);
        }
        if (a->stale)
        {
            min_timeout(&timeout, a->stale_deadline, now);
        }
        if (a->ch == CH_PROBING)
        {
            min_timeout(&timeout, a->probe_deadline, now);
        }
        if (a->queued)
        {
            min_timeout(&timeout, a->queued_deadline, now);
        }
        if (a->reasm.len > 0 && a->cmd5_out > 0 && a->cancel_out > 0 &&
                (timeout < 0 || timeout > AMBIGUITY_WAIT_MS))
        {
            timeout = AMBIGUITY_WAIT_MS;
        }

        /* poll(2) ignores negative descriptors */
        pfd[0].fd = a->dvc_fd;
        pfd[0].events = POLLIN;
        pfd[0].revents = 0;
        pfd[1].fd = a->dae_fd;
        pfd[1].events = POLLIN | (a->have_held ? POLLOUT : 0);
        pfd[1].revents = 0;
        pfd[2].fd = a->ctl_fd;
        pfd[2].events = POLLIN;
        pfd[2].revents = 0;
        rv = poll(pfd, 3, timeout);
        if (rv < 0 && errno != EINTR)
        {
            logmsg(LOG_ERR, "poll: %s", strerror(errno));
            return -1;
        }
        now = now_ms();

        if (rv > 0)
        {
            if (pfd[1].revents & (POLLIN | POLLHUP | POLLERR))
            {
                if (daemon_input(a, now) != 0)
                {
                    return -1;
                }
            }
            if (pfd[0].revents & (POLLIN | POLLHUP | POLLERR))
            {
                dvc_input(a);
            }
            if (pfd[2].revents & (POLLIN | POLLHUP | POLLERR))
            {
                if (ctl_input(a, now) != 0)
                {
                    return -1;
                }
            }
        }
        else if (rv == 0 && a->reasm.len > 0)
        {
            /* nothing more arrived: a lone HRESULT is a cancel answer */
            process_replies(a, 1);
        }

        ctaphid_tick(&a->hid, now);
        if (a->ch == CH_PROBING && now >= a->probe_deadline)
        {
            logmsg(LOG_NOTICE, "no answer from the client to the API "
                   "version probe");
            channel_drop(a, 1);
        }
        if (a->pend_active && now >= a->pend_deadline)
        {
            logmsg(LOG_NOTICE, "no reply from the client, giving up");
            respond_status(a, CTAP2_ERR_USER_ACTION_TIMEOUT);
            abandon_request(a, now);
        }
        if (a->queued && now >= a->queued_deadline)
        {
            logmsg(LOG_NOTICE, "no client to send the request to, giving up");
            a->queued = 0;
            respond_status(a, CTAP2_ERR_USER_ACTION_TIMEOUT);
        }
        if (a->stale && now >= a->stale_deadline)
        {
            logmsg(LOG_ERR, "cancelled request not answered within %d ms, "
                   "closing the channel", STALE_GIVEUP_MS);
            channel_drop(a, 1);
        }
        if (a->ctl_fd < 0 && a->ch == CH_NONE)
        {
            /* -f: there is no other channel to come */
            return -1;
        }
        if (daemon_flush(a) != 0)
        {
            return -1;
        }
    }
}

/*****************************************************************************/
/* The worker. Returns the exit status. */
static int
run_child(struct agent *a)
{
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);

    rdpewa_reasm_init(&a->reasm);
    if (daemon_connect(a) != 0)
    {
        return 1;
    }
    if (sandbox(a) != 0)
    {
        return 1;
    }
    if (a->dvc_fd >= 0)
    {
        /* -f: the channel opened before the sandbox */
        int fd = a->dvc_fd;

        a->dvc_fd = -1;
        channel_attach(a, fd, now_ms());
    }
    serve(a);
    return 1;
}

/*****************************************************************************/
static void
on_term(int sig)
{
    pid_t c = g_child;

    (void)sig;
    g_term = 1;
    if (c > 0)
    {
        kill(c, SIGTERM);
    }
}

/*****************************************************************************/
/* Client connection state from chansrv: 1 connected, 0 disconnected, -1 if
 * the session is gone */
static int
session_event(int ses_fd, int connected)
{
    struct xrdp_chan_session_state st;
    ssize_t n = recv(ses_fd, &st, sizeof(st), MSG_DONTWAIT);

    if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
    {
        return connected;
    }
    if (n != (ssize_t)sizeof(st))
    {
        return -1;
    }
    return st.is_connected != 0;
}

/*****************************************************************************/
/* Register with chansrv for session state events. Returns 1 when done. */
static int
session_register(int *ses_fd, int *connected, int quiet)
{
    WTS_CONNECTSTATE_CLASS state = WTSDisconnected;
    int fd = -1;

    if (!WTSRegisterSessionNotificationEx(WTS_CURRENT_SERVER_HANDLE, &fd, 0,
                                          NULL))
    {
        if (!quiet)
        {
            logmsg(LOG_NOTICE, "cannot register for session notifications "
                   "yet, retrying");
        }
        return 0;
    }
    /* the state chansrv sent on registration */
    if (WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE,
                                    WTS_CURRENT_SESSION, WTSConnectState,
                                    &state, NULL, NULL))
    {
        *connected = state == WTSConnected;
    }
    *ses_fd = fd;
    LOG_DBG("registered for session notifications, client %s",
            *connected ? "connected" : "disconnected");
    return 1;
}

/*****************************************************************************/
static pid_t
start_worker(struct agent *a, int *ctl, int ses_fd)
{
    int sv[2];
    pid_t pid;

    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
    {
        logmsg(LOG_ERR, "socketpair: %s", strerror(errno));
        return -1;
    }
    pid = fork();
    if (pid < 0)
    {
        logmsg(LOG_ERR, "fork: %s", strerror(errno));
        close(sv[0]);
        close(sv[1]);
        return -1;
    }
    if (pid == 0)
    {
        close(sv[0]);
        if (ses_fd >= 0)
        {
            close(ses_fd);
        }
        a->ctl_fd = sv[1];
        _exit(run_child(a));
    }
    close(sv[1]);
    *ctl = sv[0];
    g_child = pid;
    if (g_term)
    {
        kill(pid, SIGTERM);
    }
    return pid;
}

/*****************************************************************************/
/* The supervisor: keeps a worker running, and gives it a channel each time a
 * client is connected */
static int
supervise(struct agent *a)
{
    struct sigaction sa;
    int ses_fd = -1;
    int connected = 1;          /* always, with -x */
    int ctl = -1;
    int has_channel = 0;
    int open_failed = 0;
    uint64_t next_start = 0;
    uint64_t next_open = 0;
    uint64_t next_register = 0;
    int register_failed = 0;
    pid_t pid = -1;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    if (a->dvc_path == NULL)
    {
        /* known once registered with chansrv */
        connected = 0;
    }

    while (!g_term)
    {
        struct pollfd pfd[2];
        uint64_t now = now_ms();
        int timeout = -1;
        int status;

        if (a->dvc_path == NULL && ses_fd < 0 && now >= next_register)
        {
            /* chansrv keeps a channel socket open, silent, when the client
             * disconnects: the session state says when it is gone. sesman
             * starts chansrv after the session programs: retry until it is
             * there. */
            if (session_register(&ses_fd, &connected, register_failed))
            {
                register_failed = 0;
                next_open = now;
            }
            else
            {
                register_failed = 1;
                next_register = now + OPEN_RETRY_MS;
            }
        }

        if (pid > 0 && waitpid(pid, &status, WNOHANG) == pid)
        {
            logmsg(LOG_INFO, "worker %d ended (status 0x%x)", (int)pid,
                   (unsigned int)status);
            g_child = 0;
            pid = -1;
            close(ctl);
            ctl = -1;
            next_start = now + RESTART_DELAY_MS;
        }
        if (pid < 0 && now >= next_start)
        {
            pid = start_worker(a, &ctl, ses_fd);
            has_channel = 0;
            next_open = now;
            if (pid < 0)
            {
                next_start = now + RESTART_DELAY_MS;
            }
        }
        if (pid > 0 && connected && !has_channel && now >= next_open)
        {
            int fd = channel_open(a, open_failed);

            if (fd >= 0)
            {
                if (ctl_send(ctl, CTL_CHANNEL, fd) == 0)
                {
                    has_channel = 1;
                }
                close(fd);
                open_failed = 0;
            }
            else
            {
                /* the client may not be ready for it yet */
                open_failed = 1;
                next_open = now + OPEN_RETRY_MS;
            }
        }

        if (a->dvc_path == NULL && ses_fd < 0)
        {
            min_timeout(&timeout, next_register, now);
        }
        if (pid < 0)
        {
            min_timeout(&timeout, next_start, now);
        }
        else if (connected && !has_channel)
        {
            min_timeout(&timeout, next_open, now);
        }
        if (pid > 0 && (timeout < 0 || timeout > 1000))
        {
            /* check on the worker now and then */
            timeout = 1000;
        }
        pfd[0].fd = ctl;
        pfd[0].events = POLLIN;
        pfd[0].revents = 0;
        pfd[1].fd = ses_fd;
        pfd[1].events = POLLIN;
        pfd[1].revents = 0;
        if (poll(pfd, 2, timeout) <= 0)
        {
            continue;
        }
        now = now_ms();

        if (pfd[1].revents & (POLLIN | POLLHUP | POLLERR))
        {
            int c = session_event(ses_fd, connected);

            if (c < 0)
            {
                logmsg(LOG_INFO, "session ended");
                break;
            }
            if (c != connected)
            {
                connected = c;
                LOG_DBG("client %s", c ? "connected" : "disconnected");
                if (!c && has_channel)
                {
                    ctl_send(ctl, CTL_DISCONNECTED, -1);
                    has_channel = 0;
                }
                open_failed = 0;
                next_open = now;
            }
        }
        if (ctl >= 0 && (pfd[0].revents & (POLLIN | POLLHUP | POLLERR)))
        {
            int fd;
            int msg;

            while ((msg = ctl_recv(ctl, &fd)) > 0)
            {
                if (fd >= 0)
                {
                    close(fd);
                }
                if (msg == CTL_LOST)
                {
                    has_channel = 0;
                    next_open = now + RESTART_DELAY_MS;
                }
            }
            if (msg == 0)
            {
                /* the worker is ending: reaped above */
                struct timespec ts = { 0, 100000000 };

                nanosleep(&ts, NULL);
            }
        }
    }

    if (pid > 0)
    {
        kill(pid, SIGTERM);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
        {
        }
    }
    return 0;
}

/*****************************************************************************/
static void
usage(void)
{
    fprintf(stderr,
            "usage: xrdp-webauthn [-dfU] [-s socket] [-x dvc-socket]\n"
            "  -d  debug: log to stderr as well\n"
            "  -f  no supervisor: run the worker once in the foreground, "
            "until the channel fails\n"
            "  -U  continue if capability mode is not available\n"
            "  -s  daemon socket (default " DEFAULT_SOCKET_PATH ")\n"
            "  -x  use a unix stream socket instead of the xrdpapi "
            "channel (testing)\n");
}

/*****************************************************************************/
int
main(int argc, char **argv)
{
    struct agent *a = &g_agent;
    int foreground = 0;
    int ch;

    a->socket_path = DEFAULT_SOCKET_PATH;
    a->dvc_fd = -1;
    a->dae_fd = -1;
    a->ctl_fd = -1;

    while ((ch = getopt(argc, argv, "dfUs:x:h")) != -1)
    {
        switch (ch)
        {
            case 'd':
                a->debug = 1;
                break;
            case 'f':
                foreground = 1;
                break;
            case 'U':
                a->allow_unsandboxed = 1;
                break;
            case 's':
                a->socket_path = optarg;
                break;
            case 'x':
                a->dvc_path = optarg;
                break;
            default:
                usage();
                return 2;
        }
    }
    if (optind != argc)
    {
        usage();
        return 2;
    }

    /* open the syslog connection now: it has to survive cap_enter() */
    {
        char was_open[256];
        int fd;

        for (fd = 0; fd < 256; ++fd)
        {
            was_open[fd] = fcntl(fd, F_GETFD) >= 0;
        }
        openlog("xrdp-webauthn", LOG_NDELAY | LOG_PID, LOG_DAEMON);
        for (fd = 3; fd < 256; ++fd)
        {
            if (!was_open[fd] && fcntl(fd, F_GETFD) >= 0)
            {
                g_syslog_fd = fd;
                break;
            }
        }
    }

    if (foreground)
    {
        /* one channel, without following the client connection */
        a->dvc_fd = channel_open(a, 0);
        if (a->dvc_fd < 0)
        {
            return 1;
        }
        return run_child(a);
    }
    return supervise(a);
}
