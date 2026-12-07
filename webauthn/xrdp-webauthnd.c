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

/**
 * @file xrdp-webauthnd.c
 * @brief Root daemon that creates virtual FIDO HID devices (uhidN) with
 *        cuse(3) and relays 64 byte HID reports to the per-session
 *        xrdp-webauthn agent over a unix socket (see webauthn_proto.h).
 *
 * The daemon never parses CTAPHID or CBOR, it only moves fixed size reports.
 * Everything arriving on the socket is untrusted and length checked.
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/ioccom.h>
#include <sys/filio.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <dev/usb/usb_ioctl.h>
#include <cuse.h>
#include <fs/cuse/cuse_ioctl.h>

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "webauthn_proto.h"

#define MAX_DEVS 16
#define MAX_PER_UID 2
#define QUEUE_LEN 128
/* one blocked reader per device plus a few for open/close/ioctl/signal */
#define NUM_WORKERS (MAX_DEVS + 4)
#define WORKER_STACK (256 * 1024)
#define FIRST_UNIT 63
#define READ_SLICE_MS 200
#define DRAIN_WAIT_MS 2000
#define ACCEPTS_PER_WAKE 8

/* fixed identity reported by USB_GET_DEVICEINFO (pid.codes test VID/PID) */
#define WA_VENDOR_NO 0x1209
#define WA_PRODUCT_NO 0x0001

struct wa_conn
{
    int fd;
    uid_t uid;
    gid_t gid;
    struct cuse_dev *dev;
    char devname[32];
    /* main thread only */
    int active;
    int leaked;
    size_t inlen;
    uint8_t inbuf[2 * sizeof(struct wa_msg_report)];
    /* protected by g_lock */
    int dead;
    int opened;
    int reader_active;
    int inflight;
    int drop_logged;
    unsigned int head;
    unsigned int count;
    uint8_t queue[QUEUE_LEN][WA_REPORT_SIZE];
    pthread_cond_t cond;
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
/* conn slots are never freed, so a late cuse callback cannot touch freed
 * memory of ours */
static struct wa_conn g_conns[MAX_DEVS];
static int g_debug;
static int g_devfd = -1;

/* FIDO HID report descriptor: usage page 0xF1D0, usage 1, 64 byte input and
 * output reports, no report id */
static const uint8_t g_report_desc[] =
{
    0x06, 0xd0, 0xf1,       /* Usage Page (FIDO Alliance) */
    0x09, 0x01,             /* Usage (U2F HID Authenticator Device) */
    0xa1, 0x01,             /* Collection (Application) */
    0x09, 0x20,             /*   Usage (Input Report Data) */
    0x15, 0x00,             /*   Logical Minimum (0) */
    0x26, 0xff, 0x00,       /*   Logical Maximum (255) */
    0x75, 0x08,             /*   Report Size (8) */
    0x95, 0x40,             /*   Report Count (64) */
    0x81, 0x02,             /*   Input (Data, Variable, Absolute) */
    0x09, 0x21,             /*   Usage (Output Report Data) */
    0x15, 0x00,             /*   Logical Minimum (0) */
    0x26, 0xff, 0x00,       /*   Logical Maximum (255) */
    0x75, 0x08,             /*   Report Size (8) */
    0x95, 0x40,             /*   Report Count (64) */
    0x91, 0x02,             /*   Output (Data, Variable, Absolute) */
    0xc0                    /* End Collection */
};

/*****************************************************************************/
static void
wa_log(int prio, const char *fmt, ...)
{
    va_list ap;

    if (prio == LOG_DEBUG && !g_debug)
    {
        return;
    }
    va_start(ap, fmt);
    vsyslog(prio, fmt, ap);
    va_end(ap);
}

/*****************************************************************************/
static void
wa_deadline(struct timespec *ts, int ms)
{
    clock_gettime(CLOCK_MONOTONIC, ts);
    ts->tv_sec += ms / 1000;
    ts->tv_nsec += (long) (ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L)
    {
        ts->tv_sec++;
        ts->tv_nsec -= 1000000000L;
    }
}

/*****************************************************************************/
/* g_lock must be held; returns non-zero on timeout */
static int
wa_cond_wait_ms(struct wa_conn *c, int ms)
{
    struct timespec ts;

    wa_deadline(&ts, ms);
    return pthread_cond_timedwait(&c->cond, &g_lock, &ts) != 0;
}

/*****************************************************************************/
/* g_lock must be held. Never blocks. MSG_EOR is required: on FreeBSD 15.1
 * consecutive SOCK_SEQPACKET sends without it are merged into one record. */
static int
wa_send_locked(struct wa_conn *c, const void *buf, size_t len)
{
    ssize_t n;

    if (c->dead)
    {
        return ENXIO;
    }
    n = send(c->fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL | MSG_EOR);
    if (n < 0)
    {
        return errno;
    }
    if ((size_t) n != len)
    {
        return EMSGSIZE;
    }
    return 0;
}

/*****************************************************************************/
static void
wa_send_event_locked(struct wa_conn *c, uint8_t type)
{
    struct wa_msg_event ev;
    int err;

    ev.type = type;
    err = wa_send_locked(c, &ev, sizeof(ev));
    if (err != 0)
    {
        wa_log(LOG_WARNING, "%s: cannot send event %d: %s", c->devname,
               (int) type, strerror(err));
    }
}

/*****************************************************************************/
/* cuse callbacks */

static struct wa_conn *
wa_enter(struct cuse_dev *dev)
{
    struct wa_conn *c;

    c = (struct wa_conn *) cuse_dev_get_priv0(dev);
    if (c == NULL)
    {
        return NULL;
    }
    pthread_mutex_lock(&g_lock);
    c->inflight++;
    pthread_mutex_unlock(&g_lock);
    return c;
}

/*****************************************************************************/
static void
wa_leave(struct wa_conn *c)
{
    pthread_mutex_lock(&g_lock);
    c->inflight--;
    pthread_cond_broadcast(&c->cond);
    pthread_mutex_unlock(&g_lock);
}

/*****************************************************************************/
/* g_lock must be held */
static void
wa_flush_locked(struct wa_conn *c)
{
    c->head = 0;
    c->count = 0;
    c->drop_logged = 0;
}

/*****************************************************************************/
static int
wa_open(struct cuse_dev *dev, int fflags)
{
    struct wa_conn *c;
    int rv;

    (void) fflags;
    c = wa_enter(dev);
    if (c == NULL)
    {
        return CUSE_ERR_NO_DEVICE;
    }
    pthread_mutex_lock(&g_lock);
    if (c->dead)
    {
        rv = CUSE_ERR_NO_DEVICE;
    }
    else if (c->opened)
    {
        /* exclusive open */
        rv = CUSE_ERR_BUSY;
    }
    else
    {
        c->opened = 1;
        wa_flush_locked(c);
        wa_send_event_locked(c, WA_MSG_OPENED);
        rv = CUSE_ERR_NONE;
    }
    pthread_mutex_unlock(&g_lock);
    wa_leave(c);
    return rv;
}

/*****************************************************************************/
static int
wa_close(struct cuse_dev *dev, int fflags)
{
    struct wa_conn *c;

    (void) fflags;
    c = wa_enter(dev);
    if (c == NULL)
    {
        return CUSE_ERR_NONE;
    }
    pthread_mutex_lock(&g_lock);
    if (c->opened)
    {
        c->opened = 0;
        wa_flush_locked(c);
        wa_send_event_locked(c, WA_MSG_CLOSED);
    }
    pthread_cond_broadcast(&c->cond);
    pthread_mutex_unlock(&g_lock);
    wa_leave(c);
    return CUSE_ERR_NONE;
}

/*****************************************************************************/
static int
wa_read(struct cuse_dev *dev, int fflags, void *user_ptr, int len)
{
    struct wa_conn *c;
    uint8_t report[WA_REPORT_SIZE];
    int rv;

    if (len < WA_REPORT_SIZE)
    {
        return CUSE_ERR_INVALID;
    }
    c = wa_enter(dev);
    if (c == NULL)
    {
        return CUSE_ERR_NO_DEVICE;
    }
    pthread_mutex_lock(&g_lock);
    if (c->reader_active)
    {
        /* bound the number of threads parked in read() to one per device */
        pthread_mutex_unlock(&g_lock);
        wa_leave(c);
        return CUSE_ERR_BUSY;
    }
    c->reader_active = 1;
    for (;;)
    {
        if (c->dead)
        {
            rv = CUSE_ERR_NO_DEVICE;
            break;
        }
        if (c->count > 0)
        {
            memcpy(report, c->queue[c->head], sizeof(report));
            c->head = (c->head + 1) % QUEUE_LEN;
            c->count--;
            if (c->count == 0)
            {
                c->drop_logged = 0;
            }
            rv = CUSE_ERR_NONE;
            break;
        }
        if (fflags & CUSE_FFLAG_NONBLOCK)
        {
            rv = CUSE_ERR_WOULDBLOCK;
            break;
        }
        if (cuse_got_peer_signal() == 0)
        {
            rv = CUSE_ERR_SIGNAL;
            break;
        }
        wa_cond_wait_ms(c, READ_SLICE_MS);
    }
    c->reader_active = 0;
    pthread_cond_broadcast(&c->cond);
    pthread_mutex_unlock(&g_lock);
    if (rv == CUSE_ERR_NONE)
    {
        rv = cuse_copy_out(report, user_ptr, WA_REPORT_SIZE);
        if (rv == 0)
        {
            rv = WA_REPORT_SIZE;
        }
    }
    wa_leave(c);
    return rv;
}

/*****************************************************************************/
static int
wa_write(struct cuse_dev *dev, int fflags, const void *user_ptr, int len)
{
    struct wa_conn *c;
    struct wa_msg_report msg;
    uint8_t in[WA_REPORT_SIZE + 1];
    const uint8_t *data;
    int rv;
    int err;

    (void) fflags;
    if (len != WA_REPORT_SIZE && len != WA_REPORT_SIZE + 1)
    {
        return CUSE_ERR_INVALID;
    }
    rv = cuse_copy_in(user_ptr, in, len);
    if (rv != 0)
    {
        return rv;
    }
    data = in;
    if (len == WA_REPORT_SIZE + 1)
    {
        /* leading report id, only 0 (no report id) is valid */
        if (in[0] != 0)
        {
            return CUSE_ERR_INVALID;
        }
        data = in + 1;
    }
    c = wa_enter(dev);
    if (c == NULL)
    {
        return CUSE_ERR_NO_DEVICE;
    }
    msg.type = WA_MSG_OUTPUT;
    memcpy(msg.data, data, WA_REPORT_SIZE);
    pthread_mutex_lock(&g_lock);
    err = wa_send_locked(c, &msg, sizeof(msg));
    pthread_mutex_unlock(&g_lock);
    wa_leave(c);
    if (err == 0)
    {
        return len;
    }
    if (err == EAGAIN)
    {
        return CUSE_ERR_WOULDBLOCK;
    }
    return (err == ENXIO) ? CUSE_ERR_NO_DEVICE : CUSE_ERR_OTHER;
}

/*****************************************************************************/
static int
wa_poll(struct cuse_dev *dev, int fflags, int events)
{
    struct wa_conn *c;
    int rv;

    (void) fflags;
    c = wa_enter(dev);
    if (c == NULL)
    {
        return CUSE_POLL_ERROR;
    }
    rv = CUSE_POLL_NONE;
    pthread_mutex_lock(&g_lock);
    if (c->dead)
    {
        rv = CUSE_POLL_ERROR;
    }
    else
    {
        if ((events & CUSE_POLL_READ) && c->count > 0)
        {
            rv |= CUSE_POLL_READ;
        }
        if (events & CUSE_POLL_WRITE)
        {
            rv |= CUSE_POLL_WRITE;
        }
    }
    pthread_mutex_unlock(&g_lock);
    wa_leave(c);
    return rv;
}

/*****************************************************************************/
/* For ioctls cuse gives the callback a pointer into the peer's ioctl buffer
 * (not a usable local pointer): everything has to go through cuse_copy_in()
 * and cuse_copy_out(). ugd_data inside the struct is a real pointer in the
 * peer process, also reached with cuse_copy_out(). */
static int
wa_ioctl(struct cuse_dev *dev, int fflags, unsigned long cmd, void *user_data)
{
    struct usb_gen_descriptor ugd;
    struct usb_device_info info;
    int zero;
    int len;
    int rv;

    (void) dev;
    if (fflags & CUSE_FFLAG_COMPAT32)
    {
        /* struct layouts differ, not supported */
        return CUSE_ERR_INVALID;
    }
    switch ((unsigned int) cmd)
    {
        case (unsigned int) USB_GET_REPORT_DESC:
            rv = cuse_copy_in(user_data, &ugd, sizeof(ugd));
            if (rv != 0)
            {
                return rv;
            }
            len = sizeof(g_report_desc);
            if (len > ugd.ugd_maxlen)
            {
                len = ugd.ugd_maxlen;
            }
            /* As uhid(4): a NULL ugd_data asks for the length only.
             * Firefox (authenticator-rs) sizes its buffer this way. */
            if (len > 0 && ugd.ugd_data != NULL)
            {
                rv = cuse_copy_out(g_report_desc, ugd.ugd_data, len);
                if (rv != 0)
                {
                    return rv;
                }
            }
            ugd.ugd_actlen = len;
            return cuse_copy_out(&ugd, user_data, sizeof(ugd));

        case (unsigned int) USB_GET_DEVICEINFO:
            memset(&info, 0, sizeof(info));
            info.udi_vendorNo = WA_VENDOR_NO;
            info.udi_productNo = WA_PRODUCT_NO;
            strlcpy(info.udi_vendor, "xrdp", sizeof(info.udi_vendor));
            strlcpy(info.udi_product, "WebAuthn redirection",
                    sizeof(info.udi_product));
            return cuse_copy_out(&info, user_data, sizeof(info));

        case (unsigned int) USB_GET_REPORT_ID:
            zero = 0;
            return cuse_copy_out(&zero, user_data, sizeof(zero));

        case (unsigned int) FIONBIO:
        case (unsigned int) FIOASYNC:
            return CUSE_ERR_NONE;

        default:
            break;
    }
    return CUSE_ERR_INVALID;
}

static const struct cuse_methods g_methods =
{
    .cm_open = wa_open,
    .cm_close = wa_close,
    .cm_read = wa_read,
    .cm_write = wa_write,
    .cm_ioctl = wa_ioctl,
    .cm_poll = wa_poll
};

/*****************************************************************************/
static void *
wa_worker(void *arg)
{
    (void) arg;
    while (cuse_wait_and_process() == 0)
    {
    }
    wa_log(LOG_ERR, "cuse_wait_and_process failed, worker exiting");
    return NULL;
}

/*****************************************************************************/
static void
wa_sighup(int sig)
{
    /* only used to interrupt a worker (cuse signals peer signals this way) */
    (void) sig;
}

/*****************************************************************************/
/* connection management, main thread only */

static int
wa_count_uid(uid_t uid, int *total)
{
    int i;
    int n;

    n = 0;
    *total = 0;
    for (i = 0; i < MAX_DEVS; i++)
    {
        if (g_conns[i].active || g_conns[i].leaked)
        {
            (*total)++;
            if (g_conns[i].uid == uid && g_conns[i].active)
            {
                n++;
            }
        }
    }
    return n;
}

/*****************************************************************************/
static int
wa_name_in_use(const char *name)
{
    int i;

    for (i = 0; i < MAX_DEVS; i++)
    {
        if ((g_conns[i].active || g_conns[i].leaked) &&
                strcmp(g_conns[i].devname, name) == 0)
        {
            return 1;
        }
    }
    return 0;
}

/*****************************************************************************/
/* Create the device with the first free name uhid63, uhid62, ... */
static struct cuse_dev *
wa_create_device(struct wa_conn *c)
{
    struct cuse_dev *dev;
    struct stat sb;
    char name[sizeof(c->devname)];
    int unit;

    for (unit = FIRST_UNIT; unit >= 0; unit--)
    {
        snprintf(name, sizeof(name), "uhid%d", unit);
        if (wa_name_in_use(name))
        {
            continue;
        }
        if (fstatat(g_devfd, name, &sb, AT_SYMLINK_NOFOLLOW) == 0 ||
                errno != ENOENT)
        {
            continue;
        }
        dev = cuse_dev_create(&g_methods, c, NULL, c->uid, c->gid, 0600,
                              "%s", name);
        if (dev != NULL)
        {
            strlcpy(c->devname, name, sizeof(c->devname));
            return dev;
        }
    }
    return NULL;
}

/*****************************************************************************/
static void
wa_conn_close(struct wa_conn *c)
{
    int waited;

    wa_log(LOG_INFO, "closing %s for uid %u", c->devname,
           (unsigned int) c->uid);
    pthread_mutex_lock(&g_lock);
    c->dead = 1;
    pthread_cond_broadcast(&c->cond);
    pthread_mutex_unlock(&g_lock);
    /* wake blocked pollers (and let blocked readers see dead) */
    cuse_poll_wakeup();
    if (c->dev != NULL)
    {
        cuse_dev_destroy(c->dev);
        c->dev = NULL;
    }
    close(c->fd);
    c->fd = -1;
    /* callbacks still running see dead and return quickly */
    waited = 0;
    pthread_mutex_lock(&g_lock);
    while (c->inflight > 0 && waited < DRAIN_WAIT_MS)
    {
        wa_cond_wait_ms(c, 100);
        waited += 100;
    }
    if (c->inflight > 0)
    {
        wa_log(LOG_ERR, "%s: callbacks did not drain, slot retired",
               c->devname);
        c->leaked = 1;
    }
    pthread_mutex_unlock(&g_lock);
    c->active = 0;
}

/*****************************************************************************/
static void
wa_conn_new(int kq, int cfd)
{
    struct wa_conn *c;
    struct wa_msg_hello hello;
    struct kevent kev;
    cap_rights_t rights;
    uid_t uid;
    gid_t gid;
    int total;
    int i;
    int err;

    if (getpeereid(cfd, &uid, &gid) != 0)
    {
        wa_log(LOG_WARNING, "getpeereid: %s", strerror(errno));
        close(cfd);
        return;
    }
    cap_rights_init(&rights, CAP_RECV, CAP_SEND, CAP_EVENT);
    if (cap_rights_limit(cfd, &rights) != 0)
    {
        wa_log(LOG_WARNING, "cap_rights_limit(client): %s", strerror(errno));
        close(cfd);
        return;
    }
    if (wa_count_uid(uid, &total) >= MAX_PER_UID)
    {
        wa_log(LOG_WARNING, "uid %u: per-user device limit reached",
               (unsigned int) uid);
        close(cfd);
        return;
    }
    if (total >= MAX_DEVS)
    {
        wa_log(LOG_WARNING, "device limit reached");
        close(cfd);
        return;
    }
    c = NULL;
    for (i = 0; i < MAX_DEVS; i++)
    {
        if (!g_conns[i].active && !g_conns[i].leaked)
        {
            c = &g_conns[i];
            break;
        }
    }
    if (c == NULL)
    {
        close(cfd);
        return;
    }
    pthread_mutex_lock(&g_lock);
    c->fd = cfd;
    c->uid = uid;
    c->gid = gid;
    c->dev = NULL;
    c->devname[0] = '\0';
    c->dead = 0;
    c->opened = 0;
    c->reader_active = 0;
    c->inflight = 0;
    c->inlen = 0;
    wa_flush_locked(c);
    pthread_mutex_unlock(&g_lock);

    /* the slot is marked active before the device exists so that the name
     * search and limits see it */
    c->active = 1;
    c->dev = wa_create_device(c);
    if (c->dev == NULL)
    {
        wa_log(LOG_ERR, "cannot create device for uid %u",
               (unsigned int) uid);
        close(cfd);
        c->fd = -1;
        c->active = 0;
        return;
    }
    EV_SET(&kev, cfd, EVFILT_READ, EV_ADD, 0, 0, c);
    if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
    {
        wa_log(LOG_ERR, "kevent add: %s", strerror(errno));
        wa_conn_close(c);
        return;
    }
    memset(&hello, 0, sizeof(hello));
    hello.type = WA_MSG_HELLO;
    hello.version = WA_PROTO_VERSION;
    strlcpy(hello.devname, c->devname, sizeof(hello.devname));
    pthread_mutex_lock(&g_lock);
    err = wa_send_locked(c, &hello, sizeof(hello));
    pthread_mutex_unlock(&g_lock);
    if (err != 0)
    {
        wa_log(LOG_ERR, "cannot send HELLO: %s", strerror(err));
        wa_conn_close(c);
        return;
    }
    wa_log(LOG_INFO, "created %s for uid %u gid %u", c->devname,
           (unsigned int) uid, (unsigned int) gid);
}

/*****************************************************************************/
/* Queue one validated INPUT report (the device must be open) */
static void
wa_queue_input(struct wa_conn *c, const uint8_t *data)
{
    int wake;

    wake = 0;
    pthread_mutex_lock(&g_lock);
    if (c->opened)
    {
        if (c->count < QUEUE_LEN)
        {
            memcpy(c->queue[(c->head + c->count) % QUEUE_LEN], data,
                   WA_REPORT_SIZE);
            c->count++;
            wake = 1;
            pthread_cond_broadcast(&c->cond);
        }
        else if (!c->drop_logged)
        {
            c->drop_logged = 1;
            wa_log(LOG_WARNING, "%s: input queue full, dropping reports",
                   c->devname);
        }
    }
    pthread_mutex_unlock(&g_lock);
    if (wake)
    {
        cuse_poll_wakeup();
    }
}

/*****************************************************************************/
/* Handle data from an agent, returns non-zero if the connection has to be
 * closed. The data is parsed as a byte stream of fixed size messages and not
 * as one message per recv(): a sender not using MSG_EOR gets its records
 * merged by the kernel. Only INPUT messages are valid in this direction. */
static int
wa_conn_read(struct wa_conn *c)
{
    const size_t msg_len = sizeof(struct wa_msg_report);
    ssize_t n;

    n = recv(c->fd, c->inbuf + c->inlen, sizeof(c->inbuf) - c->inlen,
             MSG_DONTWAIT);
    if (n < 0)
    {
        if (errno == EAGAIN || errno == EINTR)
        {
            return 0;
        }
        return 1;
    }
    if (n == 0)
    {
        return 1;
    }
    c->inlen += (size_t) n;
    while (c->inlen >= msg_len)
    {
        if (c->inbuf[0] != WA_MSG_INPUT)
        {
            wa_log(LOG_WARNING, "%s: protocol error (type %d)", c->devname,
                   (int) c->inbuf[0]);
            return 1;
        }
        wa_queue_input(c, c->inbuf + 1);
        c->inlen -= msg_len;
        memmove(c->inbuf, c->inbuf + msg_len, c->inlen);
    }
    /* a partial message must at least start with a valid type */
    if (c->inlen > 0 && c->inbuf[0] != WA_MSG_INPUT)
    {
        wa_log(LOG_WARNING, "%s: protocol error (type %d)", c->devname,
               (int) c->inbuf[0]);
        return 1;
    }
    return 0;
}

/*****************************************************************************/
static void
wa_accept(int kq, int lfd)
{
    int cfd;
    int i;

    for (i = 0; i < ACCEPTS_PER_WAKE; i++)
    {
        cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0)
        {
            if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED)
            {
                wa_log(LOG_WARNING, "accept: %s", strerror(errno));
            }
            return;
        }
        wa_conn_new(kq, cfd);
    }
}

/*****************************************************************************/
static void
wa_main_loop(int kq, int lfd)
{
    struct kevent kev[16];
    struct wa_conn *c;
    int n;
    int i;

    for (;;)
    {
        n = kevent(kq, NULL, 0, kev, 16, NULL);
        if (n < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            wa_log(LOG_ERR, "kevent: %s", strerror(errno));
            return;
        }
        for (i = 0; i < n; i++)
        {
            if (kev[i].filter == EVFILT_SIGNAL)
            {
                wa_log(LOG_NOTICE, "signal %d, exiting", (int) kev[i].ident);
                return;
            }
            if ((int) kev[i].ident == lfd)
            {
                wa_accept(kq, lfd);
                continue;
            }
            c = (struct wa_conn *) kev[i].udata;
            if (c != NULL && c->active && c->fd == (int) kev[i].ident)
            {
                if (wa_conn_read(c))
                {
                    wa_conn_close(c);
                }
            }
        }
    }
}

/*****************************************************************************/
/* setup */

static int
wa_find_cuse_fd(void)
{
    struct stat st;
    struct stat fst;
    int maxfd;
    int fd;

    if (stat("/dev/cuse", &st) != 0)
    {
        return -1;
    }
    maxfd = getdtablesize();
    if (maxfd > 1024)
    {
        maxfd = 1024;
    }
    for (fd = 3; fd < maxfd; fd++)
    {
        if (fstat(fd, &fst) == 0 && S_ISCHR(fst.st_mode) &&
                fst.st_rdev == st.st_rdev)
        {
            return fd;
        }
    }
    return -1;
}

/*****************************************************************************/
static int
wa_limit(int fd, const char *what, const cap_rights_t *rights)
{
    if (cap_rights_limit(fd, rights) != 0)
    {
        wa_log(LOG_ERR, "cap_rights_limit(%s): %s", what, strerror(errno));
        return 1;
    }
    return 0;
}

/*****************************************************************************/
static int
wa_listen(const char *path)
{
    struct sockaddr_un sa;
    mode_t old;
    int fd;
    int probe;

    if (strlen(path) >= sizeof(sa.sun_path))
    {
        fprintf(stderr, "socket path too long\n");
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    strlcpy(sa.sun_path, path, sizeof(sa.sun_path));

    /* refuse to steal the socket of a running instance */
    probe = socket(AF_UNIX, SOCK_SEQPACKET, 0);
    if (probe >= 0)
    {
        if (connect(probe, (struct sockaddr *) &sa, sizeof(sa)) == 0)
        {
            fprintf(stderr, "another instance is listening on %s\n", path);
            close(probe);
            return -1;
        }
        close(probe);
    }
    unlink(path);
    fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        perror("socket");
        return -1;
    }
    /* mode 0666: access control is by peer uid */
    old = umask(0111);
    if (bind(fd, (struct sockaddr *) &sa, sizeof(sa)) != 0)
    {
        perror("bind");
        umask(old);
        close(fd);
        return -1;
    }
    umask(old);
    if (listen(fd, 8) != 0)
    {
        perror("listen");
        close(fd);
        return -1;
    }
    return fd;
}

/*****************************************************************************/
/* openlog(LOG_NDELAY) leaves the connected syslog socket as the first socket
 * descriptor (above stdio) open at that point; find it to narrow its rights */
static int
wa_find_socket_fd(void)
{
    struct stat st;
    int fd;

    for (fd = 3; fd < 16; fd++)
    {
        if (fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode))
        {
            return fd;
        }
    }
    return -1;
}

/*****************************************************************************/
/*
 * Capsicum setup. Root is deliberately NOT dropped before cap_enter():
 * both CUSE_IOCTL_CREATE_DEV and CUSE_IOCTL_DESTROY_DEV do
 * priv_check(PRIV_DRIVER) in the kernel on every call (not just at open of
 * /dev/cuse), so after setuid() to an unprivileged uid cuse_dev_create()
 * fails with EPERM (tested on FreeBSD 15.1: root works, uid nobody gets
 * EPERM). The daemon therefore stays uid 0 but in capability mode: no new
 * file system or socket access, only the descriptors below, each narrowed.
 */
static int
wa_sandbox(int kq, int lfd, int cusefd, int logfd, int allow_unsandboxed)
{
    cap_rights_t rights;
    static const unsigned long cuse_ioctls[] =
    {
        CUSE_IOCTL_GET_COMMAND, CUSE_IOCTL_WRITE_DATA,
        CUSE_IOCTL_READ_DATA, CUSE_IOCTL_SYNC_COMMAND,
        CUSE_IOCTL_CREATE_DEV, CUSE_IOCTL_DESTROY_DEV,
        CUSE_IOCTL_SELWAKEUP
    };
    int fd;

    cap_rights_init(&rights, CAP_FSTATAT, CAP_LOOKUP);
    if (wa_limit(g_devfd, "devfd", &rights))
    {
        return 1;
    }
    /* accepted sockets inherit the listening socket's rights: they need
     * CAP_GETSOCKOPT for getpeereid() and are narrowed right after it */
    cap_rights_init(&rights, CAP_ACCEPT, CAP_EVENT, CAP_RECV, CAP_SEND,
                    CAP_GETSOCKOPT);
    if (wa_limit(lfd, "listen", &rights))
    {
        return 1;
    }
    cap_rights_init(&rights, CAP_KQUEUE_CHANGE, CAP_KQUEUE_EVENT);
    if (wa_limit(kq, "kqueue", &rights))
    {
        return 1;
    }
    cap_rights_init(&rights, CAP_IOCTL);
    if (wa_limit(cusefd, "cuse", &rights))
    {
        return 1;
    }
    if (cap_ioctls_limit(cusefd, (const unsigned long *) cuse_ioctls,
                         sizeof(cuse_ioctls) / sizeof(cuse_ioctls[0])) != 0)
    {
        wa_log(LOG_ERR, "cap_ioctls_limit(cuse): %s", strerror(errno));
        return 1;
    }
    if (logfd >= 0)
    {
        cap_rights_init(&rights, CAP_WRITE);
        if (wa_limit(logfd, "syslog", &rights))
        {
            return 1;
        }
    }
    /* stdin: nothing; stdout/stderr: write only */
    cap_rights_init(&rights);
    if (wa_limit(STDIN_FILENO, "stdin", &rights))
    {
        return 1;
    }
    cap_rights_init(&rights, CAP_WRITE, CAP_FSTAT);
    for (fd = STDOUT_FILENO; fd <= STDERR_FILENO; fd++)
    {
        if (wa_limit(fd, "stdio", &rights))
        {
            return 1;
        }
    }
    if (cap_enter() != 0)
    {
        if (errno == ENOSYS && allow_unsandboxed)
        {
            wa_log(LOG_ERR, "capsicum not available, running unsandboxed");
            return 0;
        }
        wa_log(LOG_ERR, "cap_enter: %s", strerror(errno));
        return 1;
    }
    return 0;
}

/*****************************************************************************/
static void
wa_usage(void)
{
    fprintf(stderr,
            "usage: xrdp-webauthnd [-dU] [-p pidfile] [-s socket]\n");
    exit(2);
}

/*****************************************************************************/
int
main(int argc, char **argv)
{
    const char *sockpath;
    const char *pidpath;
    struct sigaction sa;
    struct kevent kev;
    pthread_attr_t attr;
    pthread_condattr_t cattr;
    pthread_t tid;
    int allow_unsandboxed;
    int cusefd;
    int logfd;
    int lfd;
    int kq;
    int ch;
    int rv;
    int i;

    sockpath = WA_DEFAULT_SOCKET;
    pidpath = NULL;
    allow_unsandboxed = 0;
    while ((ch = getopt(argc, argv, "dUp:s:")) != -1)
    {
        switch (ch)
        {
            case 'd':
                g_debug = 1;
                break;
            case 'U':
                allow_unsandboxed = 1;
                break;
            case 'p':
                pidpath = optarg;
                break;
            case 's':
                sockpath = optarg;
                break;
            default:
                wa_usage();
        }
    }
    if (argc != optind)
    {
        wa_usage();
    }
    if (geteuid() != 0)
    {
        fprintf(stderr, "xrdp-webauthnd must run as root\n");
        return 1;
    }
    if (!g_debug && daemon(0, 0) != 0)
    {
        perror("daemon");
        return 1;
    }
    openlog("xrdp-webauthnd", LOG_NDELAY | LOG_PID |
            (g_debug ? LOG_PERROR : 0), LOG_DAEMON);

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, SIG_IGN);
    signal(SIGINT, SIG_IGN);
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = wa_sighup;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGHUP, &sa, NULL);

    pthread_condattr_init(&cattr);
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC);
    for (i = 0; i < MAX_DEVS; i++)
    {
        g_conns[i].fd = -1;
        pthread_cond_init(&g_conns[i].cond, &cattr);
    }

    logfd = wa_find_socket_fd();
    rv = cuse_init();
    if (rv != 0)
    {
        wa_log(LOG_ERR, "cuse_init failed (%d): is cuse.ko loaded?", rv);
        return 1;
    }
    cusefd = wa_find_cuse_fd();
    if (cusefd < 0)
    {
        wa_log(LOG_ERR, "cannot find the cuse descriptor");
        return 1;
    }
    g_devfd = open("/dev", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (g_devfd < 0)
    {
        wa_log(LOG_ERR, "open /dev: %s", strerror(errno));
        return 1;
    }
    lfd = wa_listen(sockpath);
    if (lfd < 0)
    {
        return 1;
    }
    if (pidpath != NULL)
    {
        FILE *fp;

        fp = fopen(pidpath, "w");
        if (fp == NULL)
        {
            wa_log(LOG_ERR, "pidfile %s: %s", pidpath, strerror(errno));
            return 1;
        }
        fprintf(fp, "%d\n", (int) getpid());
        fclose(fp);
    }
    kq = kqueue();
    if (kq < 0)
    {
        wa_log(LOG_ERR, "kqueue: %s", strerror(errno));
        return 1;
    }
    EV_SET(&kev, lfd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
    {
        wa_log(LOG_ERR, "kevent: %s", strerror(errno));
        return 1;
    }
    EV_SET(&kev, SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
    kevent(kq, &kev, 1, NULL, 0, NULL);
    EV_SET(&kev, SIGINT, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
    kevent(kq, &kev, 1, NULL, 0, NULL);

    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, WORKER_STACK);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    for (i = 0; i < NUM_WORKERS; i++)
    {
        if (pthread_create(&tid, &attr, wa_worker, NULL) != 0)
        {
            wa_log(LOG_ERR, "pthread_create failed");
            return 1;
        }
    }

    if (wa_sandbox(kq, lfd, cusefd, logfd, allow_unsandboxed))
    {
        return 1;
    }
    wa_log(LOG_INFO, "started, capability mode %s",
           cap_sandboxed() ? "on" : "OFF");

    wa_main_loop(kq, lfd);

    for (i = 0; i < MAX_DEVS; i++)
    {
        if (g_conns[i].active)
        {
            wa_conn_close(&g_conns[i]);
        }
    }
    return 0;
}
