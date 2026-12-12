/*
 *  tvheadend, WHEP client: pulls a WebRTC stream from a WHEP server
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

#ifndef WHEP_CLIENT_H_
#define WHEP_CLIENT_H_

#include "webrtc/whip.h"

typedef struct whep_client whep_client_t;

typedef struct whep_client_conf {
  const char *name;        /* for the log */
  const char *url;         /* http:// or https:// endpoint, user:pass@ for HTTP basic */
  const char *headers;     /* extra request headers ("Key: value" lines), may be NULL */
  int         verify_peer; /* TLS certificate check */
} whep_client_conf_t;

/*
 * Connects (and reconnects) in a thread of its own until whep_client_stop(). The sink
 * callbacks come like those of a WHIP publisher (see whip_sink_ops_t). NULL on error.
 * Does not block: may be called with global_lock held.
 */
whep_client_t *whep_client_start(const whep_client_conf_t *conf, const whip_sink_ops_t *ops,
                                 void *opaque);

/* no callbacks after the return (stop() is the last one); the thread ends on its own */
void whep_client_stop(whep_client_t *c);

/* ends all sessions and waits for the threads; before rtcCleanup(), without global_lock */
void whep_client_done(void);

#endif /* WHEP_CLIENT_H_ */
