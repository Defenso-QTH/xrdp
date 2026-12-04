# WebAuthn redirection (MS-RDPEWA), FreeBSD only: see xrdp-webauthnd(8)
# and xrdp-webauthn(1).

AM_CPPFLAGS = \
  -DWA_DEFAULT_SOCKET=\"${socketdir}/webauthn.sock\" \
  -I$(top_srcdir)/common \
  -I$(top_srcdir)/xrdpapi

AM_CFLAGS = $(CBOR_CFLAGS)

sbin_PROGRAMS = xrdp-webauthnd
bin_PROGRAMS = xrdp-webauthn

xrdp_webauthnd_SOURCES = \
  webauthn_proto.h \
  xrdp-webauthnd.c

xrdp_webauthnd_LDADD = -lcuse -lpthread

noinst_LTLIBRARIES = libwebauthn.la

libwebauthn_la_SOURCES = \
  ctaphid.c \
  ctaphid.h \
  rdpewa.c \
  rdpewa.h

libwebauthn_la_LIBADD = $(CBOR_LIBS)

xrdp_webauthn_SOURCES = \
  webauthn_proto.h \
  xrdp-webauthn.c

xrdp_webauthn_LDADD = \
  libwebauthn.la \
  $(top_builddir)/xrdpapi/libxrdpapi.la \
  $(top_builddir)/common/libcommon.la \
  $(CBOR_LIBS)

dist_man_MANS = \
  xrdp-webauthn.1 \
  xrdp-webauthnd.8

# rc.d script, installed by packagers (e.g. USE_RC_SUBR in the FreeBSD port)
noinst_SCRIPTS = xrdp_webauthnd
CLEANFILES = xrdp_webauthnd
EXTRA_DIST = xrdp_webauthnd.in

xrdp_webauthnd: xrdp_webauthnd.in Makefile
	$(AM_V_GEN)sed -e 's|@sbindir[@]|$(sbindir)|g' \
	  -e 's|@socketdir[@]|$(socketdir)|g' $(srcdir)/xrdp_webauthnd.in > $@

check_PROGRAMS = test_ctaphid test_rdpewa fake_client
TESTS = test_ctaphid test_rdpewa

test_ctaphid_SOURCES = test/test_ctaphid.c
test_ctaphid_LDADD = libwebauthn.la

test_rdpewa_SOURCES = test/test_rdpewa.c
test_rdpewa_LDADD = libwebauthn.la $(CBOR_LIBS)

fake_client_SOURCES = test/fake_client.c
fake_client_LDADD = libwebauthn.la $(CBOR_LIBS) -lcrypto

EXTRA_DIST += test/wa_testclient.c
