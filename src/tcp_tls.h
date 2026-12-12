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

#ifndef TCP_TLS_H_
#define TCP_TLS_H_

#include <sys/types.h>
#include <stddef.h>

/*
 * A TLS connection is an accepted socket with an OpenSSL session attached.
 * The socket stays the identity of the connection (all existing code passes
 * the fd around), the session is found through a per-fd table. Plain
 * sockets have no table entry, so a lookup is one bounds check and one
 * pointer load.
 */
typedef struct tls_conn tls_conn_t;

#define TLS_MAXFD 65536

extern tls_conn_t *volatile tls_conn_table[TLS_MAXFD];

static inline tls_conn_t *
tls_conn_lookup(int fd)
{
  if (fd < 0 || fd >= TLS_MAXFD)
    return NULL;
  return __atomic_load_n(&tls_conn_table[fd], __ATOMIC_ACQUIRE);
}

/* Certificate/key state */
void tls_init(void);
void tls_done(void);
int  tls_reload(int force);
int  tls_usable(void);                       /* a certificate is loaded */
int  tls_hsts_enabled(void);
int  tls_listen_port(int cli, int cfg);      /* effective TLS port or 0 */
int  tls_plain_disabled(void);               /* TLS only mode in effect */
int  tls_web_port(const char **scheme);      /* web UI port + scheme to announce */
int  tls_htsp_port(void);                    /* HTSP port to announce or 0 */

/* Per-connection operations; handshake runs in the caller's thread */
int  tls_accept(int fd, int http, int timeout_ms);
void tls_close(int fd);                      /* before close(fd) */

/* I/O. Return conventions follow the plain counterparts. */
ssize_t tls_conn_read(tls_conn_t *c, void *buf, size_t len, int timeout_ms);
int     tls_conn_write(tls_conn_t *c, const void *buf, size_t len);
ssize_t tls_conn_send_nb(tls_conn_t *c, const void *buf, size_t len);
ssize_t tls_conn_sendfile(tls_conn_t *c, int infd, size_t count);
int     tls_conn_dead(tls_conn_t *c);
int     tls_conn_ktls(tls_conn_t *c);

/* Certificate information for the GUI */
const char *tls_info_subject(void);
const char *tls_info_issuer(void);
const char *tls_info_notafter(void);
const char *tls_info_sans(void);
const char *tls_info_status(void);

#endif
