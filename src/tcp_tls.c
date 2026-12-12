/*
 *  tvheadend, TLS connection layer
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <fcntl.h>
#include <poll.h>
#include <limits.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/bio.h>

#include "tvheadend.h"
#include "config.h"
#include "tcp_tls.h"

tls_conn_t *volatile tls_conn_table[TLS_MAXFD];

static int64_t tls_now_ms(void);

#ifndef POLLRDHUP
#define POLLRDHUP 0x2000
#endif
#define TLS_WRITE_TIMEOUT_MS 30000
#define TLS_EXPIRY_WARN_DAYS 14

struct tls_conn {
  int            fd;
  SSL           *ssl;
  tvh_mutex_t lock;   /* serialises SSL_* calls (SSL is not thread safe) */
  tvh_mutex_t wlock;  /* keeps whole writes together */
  int            ktls_tx;
  int            users;    /* operations in flight (atomic) */
  int            closing;  /* tls_close() has run (atomic) */
  int64_t        retired;  /* time of tls_close(), for deferred free */
  struct tls_conn *next;   /* retired list */
};

/*
 * Lifetime: tls_conn_lookup() hands out a bare pointer without a
 * reference. Every I/O operation therefore takes a "user" reference
 * (tls_use) and fails with EBADF once tls_close() has started. tls_close()
 * removes the table entry, waits for the operations in flight and parks the
 * structure on a retired list for a few seconds, so a thread that did the
 * lookup just before the close never touches freed memory.
 */
#define TLS_RETIRE_MS 3000
static tvh_mutex_t tls_retire_mutex = TVH_THREAD_MUTEX_INITIALIZER;
static tls_conn_t *tls_retired;

static int
tls_use(tls_conn_t *c)
{
  __atomic_add_fetch(&c->users, 1, __ATOMIC_ACQ_REL);
  if (__atomic_load_n(&c->closing, __ATOMIC_ACQUIRE)) {
    __atomic_sub_fetch(&c->users, 1, __ATOMIC_ACQ_REL);
    errno = EBADF;
    return 0;
  }
  return 1;
}

static void
tls_unuse(tls_conn_t *c)
{
  __atomic_sub_fetch(&c->users, 1, __ATOMIC_ACQ_REL);
}

static void
tls_conn_free(tls_conn_t *c)
{
  SSL_free(c->ssl);
  tvh_mutex_destroy(&c->lock);
  tvh_mutex_destroy(&c->wlock);
  free(c);
}

static void
tls_retire_sweep(int all)
{
  tls_conn_t *c, **pp;
  int64_t now = tls_now_ms();

  tvh_mutex_lock(&tls_retire_mutex);
  for (pp = &tls_retired; (c = *pp) != NULL; ) {
    if (all || now - c->retired >= TLS_RETIRE_MS) {
      *pp = c->next;
      tls_conn_free(c);
    } else
      pp = &c->next;
  }
  tvh_mutex_unlock(&tls_retire_mutex);
}

/* ------------------------------------------------------------------ *
 * Certificate context, reloaded when the files change
 * ------------------------------------------------------------------ */

extern char *tvheadend_tls_cert;      /* command line, override config */
extern char *tvheadend_tls_key;
extern int   tvheadend_tls_only;
extern int   tvheadend_https_port;
extern int   tvheadend_webui_port;
extern int   tvheadend_htsp_port;

static tvh_mutex_t tls_ctx_mutex;
static SSL_CTX *tls_ctx;
static char *tls_loaded_cert, *tls_loaded_key;
static struct timespec tls_cert_mtime, tls_key_mtime;
static off_t tls_cert_size, tls_key_size;
static int64_t tls_last_check;
static char tls_subject[512], tls_issuer[512], tls_notafter[64];
static char tls_sans[1024], tls_status[512];
static int tls_ktls_logged_on, tls_ktls_logged_off;

static const char *
tls_cert_path(void)
{
  return tvh_str_default(tvheadend_tls_cert, config.tls_cert_file);
}

static const char *
tls_key_path(void)
{
  const char *k = tvh_str_default(tvheadend_tls_key, config.tls_key_file);
  return k ?: tls_cert_path();   /* combined PEM */
}

/* The command line (>= 0) overrides the configured port. A TLS port
 * is only opened when a certificate could be loaded. */
int
tls_listen_port(int cli, int cfg)
{
  int port = cli >= 0 ? cli : cfg;
  if (port <= 0)
    return 0;
  if (!tls_usable()) {
    tvherror(LS_TCP, "TLS: port %d requested but no usable certificate "
             "(see --tls_cert / --tls_key or the TLS settings)", port);
    return 0;
  }
  return port;
}

int
tls_plain_disabled(void)
{
  return (tvheadend_tls_only > 0 || config.tls_only) && tls_usable();
}

/*
 * What to announce to the network (Avahi, Bonjour, HDHomeRun emulation).
 * With --tls_only the plain ports are not open, so the web UI is announced
 * with its TLS port and https, and HTSP (no TLS service type exists) is
 * not announced at all. Returns 0 when there is nothing to announce.
 */
int
tls_web_port(const char **scheme)
{
  if (tls_plain_disabled()) {
    if (scheme)
      *scheme = "https";
    return tls_listen_port(tvheadend_https_port, config.https_port);
  }
  if (scheme)
    *scheme = "http";
  return tvheadend_webui_port;
}

int
tls_htsp_port(void)
{
  return tls_plain_disabled() ? 0 : tvheadend_htsp_port;
}

int
tls_hsts_enabled(void)
{
  return config.tls_hsts;
}

static int
tls_alpn_select(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                const unsigned char *in, unsigned int inlen, void *arg)
{
  static const unsigned char http11[] = { 8, 'h','t','t','p','/','1','.','1' };

  if (SSL_get_app_data(ssl) == NULL)  /* not HTTP: no ALPN (HTSP) */
    return SSL_TLSEXT_ERR_NOACK;
  if (SSL_select_next_proto((unsigned char **)out, outlen, http11,
                            sizeof(http11), in, inlen) != OPENSSL_NPN_NEGOTIATED)
    return SSL_TLSEXT_ERR_NOACK;
  return SSL_TLSEXT_ERR_OK;
}

static void
tls_fill_info(SSL_CTX *ctx)
{
  X509 *x = SSL_CTX_get0_certificate(ctx);
  BIO *b;
  char *p;
  long l;
  GENERAL_NAMES *gens;
  int i, days = 0, secs = 0, n = 0;
  size_t o = 0;

  tls_subject[0] = tls_issuer[0] = tls_notafter[0] = tls_sans[0] = 0;
  if (x == NULL)
    return;

  X509_NAME_oneline(X509_get_subject_name(x), tls_subject, sizeof(tls_subject));
  X509_NAME_oneline(X509_get_issuer_name(x), tls_issuer, sizeof(tls_issuer));

  b = BIO_new(BIO_s_mem());
  if (b) {
    ASN1_TIME_print(b, X509_get0_notAfter(x));
    l = BIO_get_mem_data(b, &p);
    if (l > 0 && l < (long)sizeof(tls_notafter)) {
      memcpy(tls_notafter, p, l);
      tls_notafter[l] = 0;
    }
    BIO_free(b);
  }

  gens = X509_get_ext_d2i(x, NID_subject_alt_name, NULL, NULL);
  for (i = 0; gens && i < sk_GENERAL_NAME_num(gens); i++) {
    const GENERAL_NAME *g = sk_GENERAL_NAME_value(gens, i);
    char tmp[64];
    if (g->type == GEN_DNS) {
      o += snprintf(tls_sans + o, sizeof(tls_sans) - o, "%sDNS:%.*s",
                    n ? ", " : "", ASN1_STRING_length(g->d.dNSName),
                    (const char *)ASN1_STRING_get0_data(g->d.dNSName));
      n++;
    } else if (g->type == GEN_IPADD) {
      const unsigned char *ip = ASN1_STRING_get0_data(g->d.iPAddress);
      int il = ASN1_STRING_length(g->d.iPAddress);
      if (il == 4)
        snprintf(tmp, sizeof(tmp), "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
      else if (il == 16)
        inet_ntop(AF_INET6, ip, tmp, sizeof(tmp));
      else
        continue;
      o += snprintf(tls_sans + o, sizeof(tls_sans) - o, "%sIP:%s",
                    n ? ", " : "", tmp);
      n++;
    }
    if (o >= sizeof(tls_sans)) {
      o = sizeof(tls_sans) - 1;
      break;
    }
  }
  if (gens)
    GENERAL_NAMES_free(gens);

  {
    ASN1_TIME *now = ASN1_TIME_set(NULL, time(NULL));
    if (now) {
      if (ASN1_TIME_diff(&days, &secs, now, X509_get0_notAfter(x))) {
        if (days < 0 || (days == 0 && secs < 0))
          snprintf(tls_status, sizeof(tls_status),
                   "Certificate EXPIRED (%s)", tls_notafter);
        else if (days < TLS_EXPIRY_WARN_DAYS)
          snprintf(tls_status, sizeof(tls_status),
                   "WARNING: certificate expires in %d days (%s)",
                   days, tls_notafter);
        else
          snprintf(tls_status, sizeof(tls_status),
                   "OK, valid for another %d days", days);
        if (days < TLS_EXPIRY_WARN_DAYS)
          tvhwarn(LS_TCP, "TLS: %s", tls_status);
      }
      ASN1_STRING_free(now);
    }
  }
}

static SSL_CTX *
tls_ctx_create(const char *cert, const char *key, char *err, size_t errlen)
{
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  long opts;

  if (ctx == NULL) {
    snprintf(err, errlen, "SSL_CTX_new failed");
    return NULL;
  }
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  opts = SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION;
#ifdef SSL_OP_ENABLE_KTLS
  if (getenv("TVH_TLS_NO_KTLS") == NULL)   /* testing / troubleshooting aid */
    opts |= SSL_OP_ENABLE_KTLS;
#endif
  SSL_CTX_set_options(ctx, opts);
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE |
                        SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
  SSL_CTX_set_alpn_select_cb(ctx, tls_alpn_select, NULL);

  if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
      SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
      SSL_CTX_check_private_key(ctx) != 1) {
    unsigned long e = ERR_peek_last_error();
    snprintf(err, errlen, "%s", e ? ERR_reason_error_string(e) : "load failed");
    ERR_clear_error();
    SSL_CTX_free(ctx);
    return NULL;
  }
  return ctx;
}

static int
tls_stat(const char *path, struct timespec *mt, off_t *sz)
{
  struct stat st;
  if (path == NULL || stat(path, &st))
    return -1;
  *mt = st.st_ctim;   /* also changes with chmod/chown and replaced files */
  *sz = st.st_size;
  return 0;
}

/*
 * (Re)load the certificate when the configuration or the files changed.
 * A failed reload keeps the previous certificate in service.
 */
int
tls_reload(int force)
{
  const char *cert = tls_cert_path(), *key = tls_key_path();
  struct timespec cm = { 0 }, km = { 0 };
  off_t cs = 0, ks = 0;
  char err[256];
  SSL_CTX *ctx, *old;
  int changed, r = 0;

  tvh_mutex_lock(&tls_ctx_mutex);
  if (cert == NULL || key == NULL) {
    if (tls_ctx == NULL)
      snprintf(tls_status, sizeof(tls_status), "No certificate configured");
    goto out;
  }
  tls_stat(cert, &cm, &cs);
  tls_stat(key, &km, &ks);
  changed = tls_loaded_cert == NULL || strcmp(tls_loaded_cert, cert) ||
            strcmp(tls_loaded_key, key) ||
            memcmp(&cm, &tls_cert_mtime, sizeof(cm)) || cs != tls_cert_size ||
            memcmp(&km, &tls_key_mtime, sizeof(km)) || ks != tls_key_size;
  if (!changed && !force)
    goto out;

  /* remember attempt so a broken file is not retried per connection */
  free(tls_loaded_cert); free(tls_loaded_key);
  tls_loaded_cert = tvh_strdup(cert);
  tls_loaded_key  = tvh_strdup(key);
  tls_cert_mtime = cm; tls_key_mtime = km;
  tls_cert_size = cs;  tls_key_size = ks;

  ctx = tls_ctx_create(cert, key, err, sizeof(err));
  if (ctx == NULL) {
    tvherror(LS_TCP, "TLS: cannot load certificate '%s' / key '%s': %s%s",
             cert, key, err, tls_ctx ? " (keeping the previous certificate)" : "");
    if (tls_ctx == NULL)
      snprintf(tls_status, sizeof(tls_status), "ERROR: %s", err);
    else
      snprintf(tls_status, sizeof(tls_status),
               "WARNING: cannot reload the certificate (%s), still serving "
               "the previous one; the files must stay readable by the "
               "tvheadend user after the privilege drop", err);
    r = -1;
    goto out;
  }
  old = tls_ctx;
  tls_ctx = ctx;
  tls_fill_info(ctx);
  tvhinfo(LS_TCP, "TLS: certificate loaded (%s), subject %s, expires %s",
          cert, tls_subject, tls_notafter);
  if (old)
    SSL_CTX_free(old);
out:
  tvh_mutex_unlock(&tls_ctx_mutex);
  return r;
}

int
tls_usable(void)
{
  int r;
  tvh_mutex_lock(&tls_ctx_mutex);
  r = tls_ctx != NULL;
  tvh_mutex_unlock(&tls_ctx_mutex);
  return r;
}

void
tls_init(void)
{
  tvh_mutex_init(&tls_ctx_mutex, NULL);
  tls_reload(1);
#if defined(SSL_OP_ENABLE_KTLS) && !defined(OPENSSL_NO_KTLS)
  tvhinfo(LS_TCP, "TLS: %s, kernel TLS offload supported by this OpenSSL build",
          OpenSSL_version(OPENSSL_VERSION));
#else
  tvhinfo(LS_TCP, "TLS: %s, built without kernel TLS support",
          OpenSSL_version(OPENSSL_VERSION));
#endif
}

void
tls_done(void)
{
  tls_retire_sweep(1);
  tvh_mutex_lock(&tls_ctx_mutex);
  if (tls_ctx)
    SSL_CTX_free(tls_ctx);
  tls_ctx = NULL;
  free(tls_loaded_cert); free(tls_loaded_key);
  tls_loaded_cert = tls_loaded_key = NULL;
  tvh_mutex_unlock(&tls_ctx_mutex);
}

/* Cheap check on new connections; at most one stat() round per second */
static SSL_CTX *
tls_ctx_ref(void)
{
  SSL_CTX *ctx;
  int64_t now = mclk();

  if (now - tls_last_check >= sec2mono(1)) {
    tls_last_check = now;
    tls_reload(0);
  }
  tvh_mutex_lock(&tls_ctx_mutex);
  ctx = tls_ctx;
  if (ctx)
    SSL_CTX_up_ref(ctx);
  tvh_mutex_unlock(&tls_ctx_mutex);
  return ctx;
}

#define TLS_INFO_GET(name, var) \
const char *name(void) \
{ \
  static __thread char buf[sizeof(var)]; \
  tvh_mutex_lock(&tls_ctx_mutex); \
  strcpy(buf, var); \
  tvh_mutex_unlock(&tls_ctx_mutex); \
  return buf; \
}
TLS_INFO_GET(tls_info_subject, tls_subject)
TLS_INFO_GET(tls_info_issuer, tls_issuer)
TLS_INFO_GET(tls_info_notafter, tls_notafter)
TLS_INFO_GET(tls_info_sans, tls_sans)
TLS_INFO_GET(tls_info_status, tls_status)

/* ------------------------------------------------------------------ *
 * Connection handling
 * ------------------------------------------------------------------ */

static int64_t
tls_now_ms(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* 1 = ready, 0 = timeout, -1 = error. timeout < 0: wait forever */
static int
tls_wait(int fd, short ev, int timeout_ms)
{
  struct pollfd p = { .fd = fd, .events = ev };
  int r;
  do {
    r = poll(&p, 1, timeout_ms);
  } while (r < 0 && errno == EINTR);
  return r;
}

/*
 * Handshake on an accepted socket. On success the socket stays
 * O_NONBLOCK for the rest of its life: tls_conn_read/write/send_nb wait
 * with poll() themselves (timeouts, never blocking inside SSL_* while the
 * per-connection lock is held), and every I/O path on a TLS fd goes through
 * the TLS aware helpers of tcp.c (tcp_read*, tvh_write, tcp_send_nb,
 * tcp_sendfile). Code that would use read()/write() on the raw fd of a TLS
 * connection is wrong anyway (it would bypass the encryption). On failure
 * the original flags are restored and the caller closes the socket.
 */
int
tls_accept(int fd, int http, int timeout_ms)
{
  SSL_CTX *ctx;
  SSL *ssl;
  tls_conn_t *c;
  int64_t end = tls_now_ms() + timeout_ms;
  int r, e, flags;

  if (fd < 0 || fd >= TLS_MAXFD)
    return -1;
  ctx = tls_ctx_ref();
  if (ctx == NULL)
    return -1;
  ssl = SSL_new(ctx);
  SSL_CTX_free(ctx);
  if (ssl == NULL)
    return -1;
  SSL_set_fd(ssl, fd);
  SSL_set_app_data(ssl, http ? (void *)1 : NULL);
  SSL_set_accept_state(ssl);

  flags = fcntl(fd, F_GETFL);
  fcntl(fd, F_SETFL, flags | O_NONBLOCK);

  for (;;) {
    ERR_clear_error();
    r = SSL_accept(ssl);
    if (r == 1)
      break;
    e = SSL_get_error(ssl, r);
    if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
      int64_t left = end - tls_now_ms();
      if (left <= 0 || tls_wait(fd, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT,
                                (int)left) <= 0) {
        tvhdebug(LS_TCP, "TLS: handshake timeout (fd %d)", fd);
        goto fail;
      }
      continue;
    }
    tvhdebug(LS_TCP, "TLS: handshake failed (fd %d): %s", fd,
             ERR_error_string(ERR_peek_last_error(), NULL));
    goto fail;
  }

  c = calloc(1, sizeof(*c));
  if (c == NULL)
    goto fail;
  c->fd  = fd;
  c->ssl = ssl;
  tvh_mutex_init(&c->lock, NULL);
  tvh_mutex_init(&c->wlock, NULL);
#if defined(SSL_OP_ENABLE_KTLS) && !defined(OPENSSL_NO_KTLS)
  c->ktls_tx = BIO_get_ktls_send(SSL_get_wbio(ssl)) ? 1 : 0;
#endif
  if (c->ktls_tx) {
    if (!__atomic_exchange_n(&tls_ktls_logged_on, 1, __ATOMIC_RELAXED))
      tvhinfo(LS_TCP, "TLS: kernel TLS transmit active (%s, %s): "
              "sendfile() is offloaded", SSL_get_version(ssl),
              SSL_get_cipher_name(ssl));
  } else {
    if (!__atomic_exchange_n(&tls_ktls_logged_off, 1, __ATOMIC_RELAXED))
      tvhinfo(LS_TCP, "TLS: kernel TLS not used for this connection (%s, %s): "
              "userspace encryption with read()+SSL_write() fallback",
              SSL_get_version(ssl), SSL_get_cipher_name(ssl));
  }
  __atomic_store_n(&tls_conn_table[fd], c, __ATOMIC_RELEASE);
  return 0;

fail:
  ERR_clear_error();
  SSL_free(ssl);
  fcntl(fd, F_SETFL, flags);   /* the caller closes the socket */
  return -1;
}

void
tls_close(int fd)
{
  tls_conn_t *c;
  int64_t end;

  if (fd < 0 || fd >= TLS_MAXFD)
    return;
  c = __atomic_exchange_n(&tls_conn_table[fd], NULL, __ATOMIC_ACQ_REL);
  if (c == NULL)
    return;
  __atomic_store_n(&c->closing, 1, __ATOMIC_RELEASE);
  tvh_mutex_lock(&c->lock);
  SSL_set_shutdown(c->ssl, SSL_get_shutdown(c->ssl));
  ERR_clear_error();
  SSL_shutdown(c->ssl);       /* best effort close_notify, never wait */
  tvh_mutex_unlock(&c->lock);
  ERR_clear_error();
  /* wake threads waiting in poll() and let operations in flight finish */
  shutdown(fd, SHUT_RDWR);
  end = tls_now_ms() + 5000;
  while (__atomic_load_n(&c->users, __ATOMIC_ACQUIRE) > 0 &&
         tls_now_ms() < end)
    usleep(1000);

  /* free later: a thread may still hold the pointer from its lookup */
  c->retired = tls_now_ms();
  tvh_mutex_lock(&tls_retire_mutex);
  c->next = tls_retired;
  tls_retired = c;
  tvh_mutex_unlock(&tls_retire_mutex);
  tls_retire_sweep(0);
}

int
tls_conn_ktls(tls_conn_t *c)
{
  return c->ktls_tx;
}

/* Which direction to wait for after an SSL error; 0 = fatal */
static short
tls_want(int e)
{
  if (e == SSL_ERROR_WANT_READ)
    return POLLIN;
  if (e == SSL_ERROR_WANT_WRITE)
    return POLLOUT;
  return 0;
}

static int
tls_send_timeout(int fd)
{
  struct timeval tv;
  socklen_t l = sizeof(tv);
  if (!getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, &l) &&
      (tv.tv_sec || tv.tv_usec))
    return tv.tv_sec * 1000 + tv.tv_usec / 1000;
  return TLS_WRITE_TIMEOUT_MS;
}

/*
 * Read at least one byte. 0 = orderly close, -1 = error (errno set).
 */
static ssize_t
tls_conn_read_i(tls_conn_t *c, void *buf, size_t len, int timeout_ms)
{
  int64_t end = timeout_ms < 0 ? 0 : tls_now_ms() + timeout_ms;
  int r, e, se;
  short ev;

  if (len == 0)
    return 0;
  for (;;) {
    tvh_mutex_lock(&c->lock);
    ERR_clear_error();
    errno = 0;
    r = SSL_read(c->ssl, buf, len > INT_MAX ? INT_MAX : (int)len);
    se = errno;                         /* before anything can change it */
    e = r > 0 ? 0 : SSL_get_error(c->ssl, r);
    tvh_mutex_unlock(&c->lock);
    if (r > 0)
      return r;
    if (e == SSL_ERROR_ZERO_RETURN)
      return 0;
    ev = tls_want(e);
    if (ev == 0) {
      if (e == SSL_ERROR_SYSCALL && se == 0)
        return 0;                       /* peer closed without close_notify */
      if (e == SSL_ERROR_SYSCALL) {
        errno = se;
        return -1;
      }
      errno = ECONNRESET;               /* SSL_ERROR_SSL and the rest */
      return -1;
    }
    {
      int w = timeout_ms < 0 ? -1 : (int)(end - tls_now_ms());
      if (timeout_ms >= 0 && w < 0)
        w = 0;
      r = tls_wait(c->fd, ev, w);
      if (r == 0) {
        errno = ETIMEDOUT;
        return -1;
      }
      if (r < 0)
        return -1;
    }
  }
}

ssize_t
tls_conn_read(tls_conn_t *c, void *buf, size_t len, int timeout_ms)
{
  ssize_t r;
  int se;

  if (!tls_use(c))
    return -1;
  r = tls_conn_read_i(c, buf, len, timeout_ms);
  se = errno;
  tls_unuse(c);
  errno = se;
  return r;
}

/* Write everything. 0 = ok, 1 = failure (like tvh_write). */
static int
tls_conn_write_i(tls_conn_t *c, const void *buf, size_t len)
{
  size_t off = 0;
  int r, e, se, tmo = tls_send_timeout(c->fd), rv = 0;
  short ev;

  tvh_mutex_lock(&c->wlock);
  while (off < len) {
    tvh_mutex_lock(&c->lock);
    ERR_clear_error();
    errno = 0;
    r = SSL_write(c->ssl, (const char *)buf + off,
                  len - off > INT_MAX ? INT_MAX : (int)(len - off));
    se = errno;
    e = r > 0 ? 0 : SSL_get_error(c->ssl, r);
    tvh_mutex_unlock(&c->lock);
    if (r > 0) {
      off += r;
      continue;
    }
    ev = tls_want(e);
    if (ev == 0) {
      errno = (e == SSL_ERROR_SYSCALL && se) ? se : EPIPE;
      rv = 1;
      break;
    }
    r = tls_wait(c->fd, ev, tmo);
    if (r <= 0) {
      if (r == 0)
        errno = ETIMEDOUT;
      rv = 1;
      break;
    }
  }
  se = errno;
  tvh_mutex_unlock(&c->wlock);
  errno = se;
  return rv;
}

int
tls_conn_write(tls_conn_t *c, const void *buf, size_t len)
{
  int r, se;

  if (!tls_use(c))
    return 1;
  r = tls_conn_write_i(c, buf, len);
  se = errno;
  tls_unuse(c);
  errno = se;
  return r;
}

/* Non-blocking write: like send(MSG_DONTWAIT) */
ssize_t
tls_conn_send_nb(tls_conn_t *c, const void *buf, size_t len)
{
  int r, e, se;

  if (!tls_use(c))
    return -1;
  tvh_mutex_lock(&c->wlock);
  tvh_mutex_lock(&c->lock);
  ERR_clear_error();
  errno = 0;
  r = SSL_write(c->ssl, buf, len > INT_MAX ? INT_MAX : (int)len);
  se = errno;
  e = r > 0 ? 0 : SSL_get_error(c->ssl, r);
  tvh_mutex_unlock(&c->lock);
  tvh_mutex_unlock(&c->wlock);
  tls_unuse(c);
  if (r > 0)
    return r;
  errno = tls_want(e) ? EAGAIN : (e == SSL_ERROR_SYSCALL && se ? se : EPIPE);
  return -1;
}

/*
 * Send up to 'count' bytes of the file at its current position.
 * Returns the number of bytes sent (> 0) or -1.
 */
static ssize_t
tls_conn_sendfile_i(tls_conn_t *c, int infd, size_t count)
{
  size_t total = 0;
  char *buf;
  ssize_t n;

#if defined(SSL_OP_ENABLE_KTLS) && !defined(OPENSSL_NO_KTLS) && \
    OPENSSL_VERSION_NUMBER >= 0x30000000L
  if (c->ktls_tx) {
    off_t off = lseek(infd, 0, SEEK_CUR);
    int tmo = tls_send_timeout(c->fd), e, se;
    ssize_t r;
    short ev;

    if (off < 0)
      return -1;
    tvh_mutex_lock(&c->wlock);
    for (;;) {
      tvh_mutex_lock(&c->lock);
      ERR_clear_error();
      errno = 0;
      r = SSL_sendfile(c->ssl, infd, off, count, 0);
      se = errno;
      e = r > 0 ? 0 : SSL_get_error(c->ssl, (int)r);
      tvh_mutex_unlock(&c->lock);
      if (r > 0) {
        lseek(infd, off + r, SEEK_SET);
        tvh_mutex_unlock(&c->wlock);
        return r;
      }
      ev = tls_want(e);
      if (ev == 0 || tls_wait(c->fd, ev, tmo) <= 0) {
        if (ev == 0)
          errno = (e == SSL_ERROR_SYSCALL && se) ? se : EPIPE;
        se = errno;
        tvh_mutex_unlock(&c->wlock);
        errno = se;
        return -1;
      }
    }
  }
#endif

  /* userspace fallback */
  buf = malloc(65536);
  if (buf == NULL)
    return -1;
  while (total < count) {
    size_t want = count - total > 65536 ? 65536 : count - total;
    n = read(infd, buf, want);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      break;
    if (tls_conn_write(c, buf, n)) {
      free(buf);
      return -1;
    }
    total += n;
  }
  free(buf);
  if (total == 0)
    return -1;
  return total;
}

ssize_t
tls_conn_sendfile(tls_conn_t *c, int infd, size_t count)
{
  ssize_t r;
  int se;

  if (!tls_use(c))
    return -1;
  r = tls_conn_sendfile_i(c, infd, count);
  se = errno;
  tls_unuse(c);
  errno = se;
  return r;
}

/* 1 when the peer has gone away (FIN/RST), 0 otherwise */
int
tls_conn_dead(tls_conn_t *c)
{
  struct pollfd p = { .fd = c->fd, .events = POLLRDHUP };
  int err = 0, r = 0;
  socklen_t l = sizeof(err);

  if (!tls_use(c))
    return 1;
  if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &err, &l) || err)
    r = 1;
  else if (poll(&p, 1, 0) > 0 && (p.revents & (POLLRDHUP | POLLHUP | POLLERR)))
    r = 1;
  tls_unuse(c);
  return r;
}
