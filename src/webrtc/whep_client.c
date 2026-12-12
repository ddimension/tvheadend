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

/*
 * A recvonly offer (H.264/H.265, Opus) with all candidates is POSTed to the
 * endpoint; without Opus in the answer (some servers answer with all offered codecs
 * and send the first of theirs, so Opus is offered alone first) the offer is repeated
 * at once with Opus/PCMU/PCMA, which the client then keeps until it is stopped; the answer (200/201) is reduced to one codec per section like a
 * WHIP offer (whip_sdp_filter()) and the media goes to the sink through the same
 * path as that of a WHIP publisher (whip_feed_frame()). A session which fails,
 * disconnects or stops delivering is replaced by a new one, with a growing pause.
 * A Location of the answer gets a DELETE when the session ends (RFC 9725).
 *
 * Every client has a detached thread; whep_client_stop() only detaches the sink, so
 * neither the HTTP requests nor the teardown block the caller. The client is freed by
 * the later of the two (thread end, whep_client_stop()). The libdatachannel callbacks
 * get the session number as user pointer and find the client by it (whepc_cb_enter()):
 * a callback which runs late finds nothing.
 */

#include "tvheadend.h"
#include "http.h"
#include "url.h"
#include "tvhpoll.h"
#include "webrtc/whep_client.h"
#include "webrtc/whep_ice.h"
#include <rtc/rtc.h>

#define WHEPC_GATHER_TO     sec2mono(3)
#define WHEPC_HTTP_TO       sec2mono(10)
#define WHEPC_DELETE_TO     sec2mono(2)
#define WHEPC_CONNECT_TO    sec2mono(15)
#define WHEPC_DISCONNECT_TO sec2mono(5)
#define WHEPC_STALE_TO      sec2mono(10)     /* connected, but no media */
#define WHEPC_VSTALL        sec2mono(1)      /* video gap: PLI when it resumes */
#define WHEPC_RETRY_MIN     2                /* s */
#define WHEPC_RETRY_MAX     30
#define WHEPC_ANSWER_MAX    (256 * 1024)

struct whep_client {
  LIST_ENTRY(whep_client) link;    /* whepc_mutex: link, sess, cbref, stopped, ended */
  uintptr_t        sess;           /* the session the callbacks may use, 0 none */
  int              cbref;          /* callbacks running */
  int              stopped, ended; /* whep_client_stop() was called / the thread ended */
  char            *name, *url, *headers;
  int              verify;
  int              g711;           /* offer G.711 as well: Opus alone did not work */
  pthread_t        tid;

  tvh_mutex_t      flock;          /* feed, info (the consumer calls) */
  whip_feed_t      feed;
  whip_stream_info_t info;
  int              live;           /* the session delivers to the feed */

  tvh_mutex_t      lock;           /* the fields below */
  tvh_cond_t       cond;
  int              stop;
  int              pc, vtr, atr;
  int              vpt, apt;       /* the payload types of the answer */
  rtcState         state;
  int              gathered, closing;
  int64_t          t0, connected, disconnected, last_media, last_video;
  whip_ts_t        vts, ats;
  uint64_t         vframes, aframes, badpt;
};

static LIST_HEAD(, whep_client) whepc_list;
static tvh_mutex_t whepc_mutex = TVH_THREAD_MUTEX_INITIALIZER;
static tvh_cond_t  whepc_cond;
static int         whepc_cond_ok, whepc_exit;
static uintptr_t   whepc_sess_next;

static const char *
whepc_vname(int v)
{
  return v == WHIP_V_H265 ? "H265" : v == WHIP_V_H264 ? "H264" : "none";
}

static const char *
whepc_aname(int a)
{
  return a == WHIP_A_OPUS ? "Opus" : a == WHIP_A_PCMU ? "PCMU" : a == WHIP_A_PCMA ? "PCMA" : "none";
}

/* c->lock held */
static int
whepc_quit(whep_client_t *c)
{
  return c->stop || atomic_get(&whepc_exit);
}

static int
whepc_quit_unlocked(whep_client_t *c)
{
  int r;

  tvh_mutex_lock(&c->lock);
  r = whepc_quit(c);
  tvh_mutex_unlock(&c->lock);
  return r;
}

/* HTTP ----------------------------------------------------------------- */

/*
 * One request with a body of SDP (or none); the status code, 0 if there was no answer (the
 * reason in *err). The answer body and its Location into *rbody / *rloc (malloc'd) when wanted.
 */
static int
whepc_http(whep_client_t *c, http_cmd_t cmd, const char *url, const char *body,
           int64_t timeout, int interruptible, char **rbody, char **rloc, int *err)
{
  http_client_t *hc;
  http_arg_list_t h;
  tvhpoll_t *efd;
  tvhpoll_event_t ev;
  const char *loc;
  char len[24];
  url_t u;
  int r, code = 0;
  int64_t until = getmonoclock() + timeout;

  *err = EINVAL;
  urlinit(&u);
  if (urlparse(url, &u) || u.host == NULL || u.scheme == NULL) {
    urlreset(&u);
    return 0;
  }
  *err = EHOSTUNREACH;
  hc = http_client_connect(NULL, HTTP_VERSION_1_1, u.scheme, u.host, u.port, NULL);
  if (hc == NULL) {
    urlreset(&u);
    return 0;
  }
  http_client_ssl_peer_verify(hc, c->verify);
  efd = tvhpoll_create(1);
  hc->hc_efd = efd;
  hc->hc_data_limit = WHEPC_ANSWER_MAX;
  http_arg_init(&h);
  http_client_basic_args(hc, &h, &u, 1);
  http_client_add_args(hc, &h, c->headers);
  if (body) {
    snprintf(len, sizeof(len), "%zu", strlen(body));
    http_arg_set(&h, "Content-Type", "application/sdp");
    http_arg_set(&h, "Content-Length", len);
  }
  tvh_mutex_lock(&hc->hc_mutex);
  r = http_client_send(hc, cmd, u.path, u.query, &h, (void *)body, body ? strlen(body) : 0);
  tvh_mutex_unlock(&hc->hc_mutex);
  while (r >= 0 && r != HTTP_CON_DONE) {
    if (getmonoclock() >= until || (interruptible && whepc_quit_unlocked(c))) {
      r = -ETIMEDOUT;
      break;
    }
    if (tvhpoll_wait(efd, &ev, 1, 200) <= 0)
      continue;
    r = http_client_run(hc);
  }
  if (r == HTTP_CON_DONE) {
    code = hc->hc_code;
    if (rbody && hc->hc_data && hc->hc_data_size)
      *rbody = tvh_strndup(hc->hc_data, hc->hc_data_size);
    if (rloc && (loc = http_arg_get(&hc->hc_args, "Location")) != NULL && loc[0])
      *rloc = tvh_strdup(loc);
  } else {
    *err = r < 0 ? -r : EIO;
  }
  http_client_close(hc);
  tvhpoll_destroy(efd);
  urlreset(&u);
  return code;
}

static int
whepc_port(const url_t *u)
{
  return u->port ?: !strcasecmp(u->scheme, "https") ? 443 : 80;
}

/*
 * A Location (absolute, absolute path or relative) against the endpoint (malloc'd).
 * An absolute one is used only on the endpoint's origin (rebuilt from the endpoint URL, so
 * with its userinfo); on another origin NULL: no credentials or custom headers go there.
 */
static char *
whepc_resolve(const char *base, const char *loc)
{
  const char *p, *e;
  char *r;
  size_t n;
  url_t ub, ul;
  int same;

  if (strstr(loc, "://")) {
    urlinit(&ub);
    urlinit(&ul);
    same = !urlparse(base, &ub) && !urlparse(loc, &ul) && ub.scheme && ul.scheme &&
           ub.host && ul.host && !strcasecmp(ub.scheme, ul.scheme) &&
           !strcasecmp(ub.host, ul.host) && whepc_port(&ub) == whepc_port(&ul);
    urlreset(&ub);
    urlreset(&ul);
    if (!same)
      return NULL;
    p = strstr(loc, "://") + 3;
    loc = p + strcspn(p, "/?#");
    if (loc[0] != '/')
      return NULL;
  }
  p = strstr(base, "://");
  p = p ? p + 3 : base;
  if (loc[0] == '/') {
    n = strcspn(p, "/?#") + (p - base);
  } else {
    e = p + strcspn(p, "?#");
    while (e > p && e[-1] != '/')
      e--;
    n = e > p ? (size_t)(e - base) : strcspn(p, "/?#") + (p - base);
  }
  r = tvh_malloc(n + strlen(loc) + 2);
  memcpy(r, base, n);
  snprintf(r + n, strlen(loc) + 2, "%s%s", (loc[0] != '/' && (n == 0 || r[n - 1] != '/')) ? "/" : "", loc);
  return r;
}

/* libdatachannel callbacks --------------------------------------------- */

static whep_client_t *
whepc_cb_enter(void *ptr)
{
  uintptr_t sess = (uintptr_t)ptr;
  whep_client_t *c;

  if (sess == 0)
    return NULL;
  tvh_mutex_lock(&whepc_mutex);
  LIST_FOREACH(c, &whepc_list, link)
    if (c->sess == sess) {
      c->cbref++;
      break;
    }
  tvh_mutex_unlock(&whepc_mutex);
  return c;
}

static void
whepc_cb_leave(whep_client_t *c)
{
  tvh_mutex_lock(&whepc_mutex);
  if (--c->cbref == 0)
    tvh_cond_signal(&whepc_cond, 1);
  tvh_mutex_unlock(&whepc_mutex);
}

static void
whepc_cb_state(int pc, rtcState state, void *ptr)
{
  whep_client_t *c = whepc_cb_enter(ptr);

  if (c == NULL)
    return;
  tvh_mutex_lock(&c->lock);
  c->state = state;
  if (state == RTC_CONNECTED) {
    c->connected = c->last_media = getmonoclock();
    c->disconnected = 0;
  } else if (state == RTC_DISCONNECTED) {
    c->disconnected = getmonoclock();
  } else if (state == RTC_FAILED || state == RTC_CLOSED) {
    c->closing = 1;
  }
  tvh_cond_signal(&c->cond, 1);
  tvh_mutex_unlock(&c->lock);
  tvhtrace(LS_WEBRTC, "whep: %s: state %d", c->name, state);
  whepc_cb_leave(c);
}

static void
whepc_cb_gathering(int pc, rtcGatheringState state, void *ptr)
{
  whep_client_t *c;

  if (state != RTC_GATHERING_COMPLETE || (c = whepc_cb_enter(ptr)) == NULL)
    return;
  tvh_mutex_lock(&c->lock);
  c->gathered = 1;
  tvh_cond_signal(&c->cond, 1);
  tvh_mutex_unlock(&c->lock);
  whepc_cb_leave(c);
}

static void
whepc_cb_frame0(whep_client_t *c, int tr, const char *data, int size, const rtcFrameInfo *fi)
{
  int video = tr == c->vtr, stall;
  int64_t now = getmonoclock(), pts;

  tvh_mutex_lock(&c->lock);
  if (fi->payloadType != (video ? c->vpt : c->apt)) {
    /* not the codec of the answer: the depacketizer and the decoder would misread it */
    if (c->badpt++ == 0)
      tvhwarn(LS_WEBRTC, "whep: %s: %s payload type %d instead of %d of the answer, dropped",
              c->name, video ? "video" : "audio", fi->payloadType, video ? c->vpt : c->apt);
    tvh_mutex_unlock(&c->lock);
    return;
  }
  c->last_media = now;
  if (video) {
    c->vframes++;
    stall = c->last_video && now - c->last_video > WHEPC_VSTALL;
    c->last_video = now;
  } else {
    c->aframes++;
    stall = 0;
  }
  pts = whip_rtp_pts(video ? &c->vts : &c->ats, fi->timestamp, now - c->t0);
  tvh_mutex_unlock(&c->lock);
  if (stall) {
    tvhdebug(LS_WEBRTC, "whep: %s: video resumed after a gap, requesting a key frame", c->name);
    rtcRequestKeyframe(tr);
  }
  tvh_mutex_lock(&c->flock);
  if (c->live)
    whip_feed_frame(&c->feed, &c->info, tr, video, (const uint8_t *)data, size, pts, now);
  tvh_mutex_unlock(&c->flock);
}

static void
whepc_cb_frame(int tr, const char *data, int size, const rtcFrameInfo *fi, void *ptr)
{
  whep_client_t *c;

  if (size <= 0 || (c = whepc_cb_enter(ptr)) == NULL)
    return;
  whepc_cb_frame0(c, tr, data, size, fi);
  whepc_cb_leave(c);
}

/* sessions ------------------------------------------------------------- */

static const char whepc_video_sdp[] =
  "m=video 9 UDP/TLS/RTP/SAVPF 96 97 98 99\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=mid:0\r\n"
  "a=recvonly\r\n"
  "a=rtcp-mux\r\n"
  "a=rtcp-rsize\r\n"
  "a=rtpmap:96 H264/90000\r\n"
  "a=rtcp-fb:96 nack pli\r\n"
  "a=fmtp:96 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n"
  "a=rtpmap:97 H264/90000\r\n"
  "a=rtcp-fb:97 nack pli\r\n"
  "a=fmtp:97 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d001f\r\n"
  "a=rtpmap:98 H264/90000\r\n"
  "a=rtcp-fb:98 nack pli\r\n"
  "a=fmtp:98 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=640034\r\n"
  "a=rtpmap:99 H265/90000\r\n"
  "a=rtcp-fb:99 nack pli\r\n";

static const char whepc_opus_sdp[] =
  "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=mid:1\r\n"
  "a=recvonly\r\n"
  "a=rtcp-mux\r\n"
  "a=rtpmap:111 opus/48000/2\r\n"
  "a=fmtp:111 minptime=10;useinbandfec=1\r\n";

static const char whepc_audio_sdp[] =
  "m=audio 9 UDP/TLS/RTP/SAVPF 111 0 8\r\n"
  "c=IN IP4 0.0.0.0\r\n"
  "a=mid:1\r\n"
  "a=recvonly\r\n"
  "a=rtcp-mux\r\n"
  "a=rtpmap:111 opus/48000/2\r\n"
  "a=fmtp:111 minptime=10;useinbandfec=1\r\n"
  "a=rtpmap:0 PCMU/8000\r\n"
  "a=rtpmap:8 PCMA/8000\r\n";

static void
whepc_session_close(whep_client_t *c, char *location)
{
  int vtr, atr, pc, code, err;

  tvh_mutex_lock(&c->flock);
  c->live = 0;
  whip_feed_stop(&c->feed);
  tvh_mutex_unlock(&c->flock);
  tvh_mutex_lock(&whepc_mutex);           /* no callback uses c from here on */
  c->sess = 0;
  while (c->cbref > 0)
    tvh_cond_wait(&whepc_cond, &whepc_mutex);
  tvh_mutex_unlock(&whepc_mutex);
  tvh_mutex_lock(&c->lock);
  vtr = c->vtr; atr = c->atr; pc = c->pc;
  tvh_mutex_unlock(&c->lock);
  if (vtr > 0)
    rtcDeleteTrack(vtr);
  if (atr > 0)
    rtcDeleteTrack(atr);
  if (pc > 0)
    rtcDeletePeerConnection(pc);
  tvh_mutex_lock(&c->lock);
  c->vtr = c->atr = c->pc = -1;
  tvh_mutex_unlock(&c->lock);
  if (location) {
    /* the custom headers (a bearer token) only go to the endpoint's origin, see whepc_resolve() */
    code = whepc_http(c, HTTP_CMD_DELETE, location, NULL, WHEPC_DELETE_TO, 0, NULL, NULL, &err);
    tvhdebug(LS_WEBRTC, "whep: %s: DELETE of the session: %d", c->name, code);
    free(location);
  }
}

/* one session until it ends; 1 when it delivered media; *again: repeat at once (with G.711) */
static int
whepc_session(whep_client_t *c, int *again)
{
  rtcConfiguration cfg;
  whep_ice_server_t srv[WHEP_ICE_MAX];
  char ice_buf[WHEP_ICE_MAX][1200];
  const char *ice[WHEP_ICE_MAX];
  char *offer = NULL, *answer = NULL, *sdp = NULL, *loc = NULL, *location = NULL;
  char err[160] = "";
  whip_stream_info_t info;
  int pc, vtr, atr, n, k, code, herr, gathered, closing, media = 0;
  int64_t until, now;
  uint64_t vframes, aframes;
  const char *why = NULL;

  memset(&cfg, 0, sizeof(cfg));
  cfg.disableAutoNegotiation = true;
  n = whep_ice_current("whep", srv, WHEP_ICE_MAX);
  for (k = 0; k < n; k++) {
    whep_ice_rtc(&srv[k], ice_buf[k], sizeof(ice_buf[k]));
    ice[k] = ice_buf[k];
  }
  cfg.iceServers = n > 0 ? ice : NULL;
  cfg.iceServersCount = n;

  tvh_mutex_lock(&c->lock);
  c->gathered = c->closing = 0;
  c->connected = c->disconnected = c->last_media = c->last_video = 0;
  c->vframes = c->aframes = c->badpt = 0;
  memset(&c->vts, 0, sizeof(c->vts));
  memset(&c->ats, 0, sizeof(c->ats));
  c->state = RTC_NEW;
  tvh_mutex_unlock(&c->lock);

  tvh_mutex_lock(&whepc_mutex);
  if (++whepc_sess_next == 0)
    whepc_sess_next = 1;
  c->sess = whepc_sess_next;
  tvh_mutex_unlock(&whepc_mutex);
  pc = rtcCreatePeerConnection(&cfg);
  if (pc < 0) {
    tvherror(LS_WEBRTC, "whep: %s: rtcCreatePeerConnection failed: %d", c->name, pc);
    tvh_mutex_lock(&whepc_mutex);
    c->sess = 0;
    tvh_mutex_unlock(&whepc_mutex);
    return 0;
  }
  rtcSetUserPointer(pc, (void *)c->sess);
  rtcSetStateChangeCallback(pc, whepc_cb_state);
  rtcSetGatheringStateChangeCallback(pc, whepc_cb_gathering);
  vtr = rtcAddTrack(pc, whepc_video_sdp);
  atr = rtcAddTrack(pc, c->g711 ? whepc_audio_sdp : whepc_opus_sdp);
  tvh_mutex_lock(&c->lock);
  c->pc = pc; c->vtr = vtr; c->atr = atr;
  tvh_mutex_unlock(&c->lock);
  if (vtr < 0 || atr < 0) {
    tvherror(LS_WEBRTC, "whep: %s: rtcAddTrack failed: %d/%d", c->name, vtr, atr);
    goto fail;
  }
  rtcSetUserPointer(vtr, (void *)c->sess);
  rtcSetUserPointer(atr, (void *)c->sess);
  if (rtcSetLocalDescription(pc, "offer") < 0) {
    tvherror(LS_WEBRTC, "whep: %s: unable to create the offer", c->name);
    goto fail;
  }

  /* non-trickle: the offer carries the candidates */
  until = getmonoclock() + WHEPC_GATHER_TO;
  tvh_mutex_lock(&c->lock);
  while (!c->gathered && !c->closing && !whepc_quit(c) && getmonoclock() < until)
    tvh_cond_timedwait(&c->cond, &c->lock, until);
  gathered = c->gathered;
  closing = c->closing;
  tvh_mutex_unlock(&c->lock);
  if (whepc_quit_unlocked(c))
    goto fail;
  if (closing) {
    tvhwarn(LS_WEBRTC, "whep: %s: the connection closed while gathering candidates", c->name);
    goto fail;
  }
  if (!gathered)
    tvhwarn(LS_WEBRTC, "whep: %s: ICE gathering not complete after %d ms, offering the candidates found",
            c->name, (int)mono2ms(WHEPC_GATHER_TO));
  offer = malloc(16384);
  if (offer == NULL || rtcGetLocalDescription(pc, offer, 16384) < 0) {
    tvherror(LS_WEBRTC, "whep: %s: no local description", c->name);
    goto fail;
  }

  code = whepc_http(c, HTTP_CMD_POST, c->url, offer, WHEPC_HTTP_TO, 1, &answer, &loc, &herr);
  if (whepc_quit_unlocked(c))
    goto fail;
  if (code != HTTP_STATUS_OK && code != HTTP_STATUS_CREATED) {
    if (!c->g711 && code >= 400 && code < 500 && code != HTTP_STATUS_UNAUTHORIZED &&
        code != HTTP_STATUS_FORBIDDEN && code != HTTP_STATUS_NOT_FOUND) {
      tvhinfo(LS_WEBRTC, "whep: %s: HTTP %d for the offer with Opus, offering G.711 as well",
              c->name, code);
      c->g711 = *again = 1;
    } else if (code)
      tvhwarn(LS_WEBRTC, "whep: %s: the server answered the offer with HTTP %d", c->name, code);
    else
      tvhwarn(LS_WEBRTC, "whep: %s: no answer from the server: %s", c->name, strerror(herr));
    goto fail;
  }
  if (loc) {
    location = whepc_resolve(c->url, loc);
    if (location == NULL)
      tvhdebug(LS_WEBRTC, "whep: %s: the session URL is on another server, no DELETE", c->name);
    free(loc);
    loc = NULL;
  }
  if (answer == NULL ||
      (sdp = whip_sdp_filter_answer(answer, &info, err, sizeof(err))) == NULL) {
    tvhwarn(LS_WEBRTC, "whep: %s: unusable answer: %s", c->name, err[0] ? err : "invalid SDP");
    goto fail;
  }
  if (!c->g711 && info.acodec == WHIP_A_NONE) {
    tvhinfo(LS_WEBRTC, "whep: %s: no Opus in the answer, offering G.711 as well", c->name);
    c->g711 = *again = 1;
    goto fail;
  }
  tvhtrace(LS_WEBRTC, "whep: %s: answer\n%s", c->name, sdp);
  tvh_mutex_lock(&c->lock);
  c->vts.clock = 90000;
  c->ats.clock = info.arate;
  c->vpt = info.vpt;
  c->apt = info.apt;
  c->t0 = getmonoclock();
  tvh_mutex_unlock(&c->lock);
  if (rtcSetRemoteDescription(pc, sdp, "answer") < 0) {
    tvhwarn(LS_WEBRTC, "whep: %s: the answer was refused", c->name);
    goto fail;
  }
  if (info.vcodec == WHIP_V_H265)
    rtcSetH265Depacketizer(vtr, RTC_NAL_SEPARATOR_LONG_START_SEQUENCE);
  else if (info.vcodec == WHIP_V_H264)
    rtcSetH264Depacketizer(vtr, RTC_NAL_SEPARATOR_LONG_START_SEQUENCE);
  switch (info.acodec) {
  case WHIP_A_OPUS: rtcSetOpusDepacketizer(atr); break;
  case WHIP_A_PCMU: rtcSetPCMUDepacketizer(atr); break;
  case WHIP_A_PCMA: rtcSetPCMADepacketizer(atr); break;
  }
  if (info.vcodec) {
    rtcChainRtcpReceivingSession(vtr);
    rtcSetFrameCallback(vtr, whepc_cb_frame);
  }
  if (info.acodec) {
    rtcChainRtcpReceivingSession(atr);
    rtcSetFrameCallback(atr, whepc_cb_frame);
  }
  tvh_mutex_lock(&c->flock);
  c->info = info;
  c->feed.started = 0;
  c->live = 1;
  tvh_mutex_unlock(&c->flock);
  tvhinfo(LS_WEBRTC, "whep: %s: session started (HTTP %d%s): video %s, audio %s", c->name, code,
          location ? ", with a session URL" : "", whepc_vname(info.vcodec), whepc_aname(info.acodec));

  tvh_mutex_lock(&c->lock);
  while (!whepc_quit(c)) {
    now = getmonoclock();
    media |= c->last_media && c->vframes + c->aframes > 0;
    if (c->closing)
      why = c->state == RTC_FAILED ? "connection failed" : "connection closed";
    else if (c->disconnected && now - c->disconnected > WHEPC_DISCONNECT_TO)
      why = "disconnected";
    else if (!c->connected && now - c->t0 > WHEPC_CONNECT_TO)
      why = "no connection established";
    else if (c->connected && now - c->last_media > WHEPC_STALE_TO)
      why = "no media";
    else if (c->connected && info.vcodec && now - (c->last_video ?: c->connected) > WHEPC_STALE_TO)
      why = "no video";
    if (why)
      break;
    tvh_cond_timedwait(&c->cond, &c->lock, now + ms2mono(500));
  }
  vframes = c->vframes;
  aframes = c->aframes;
  tvh_mutex_unlock(&c->lock);
  tvhinfo(LS_WEBRTC, "whep: %s: session ended (%s): video %"PRIu64" frames, audio %"PRIu64" frames",
          c->name, why ?: "stopped", vframes, aframes);
  whepc_session_close(c, location);
  free(offer);
  free(answer);
  free(sdp);
  return media;

fail:
  whepc_session_close(c, location);
  free(loc);
  free(offer);
  free(answer);
  free(sdp);
  return 0;
}

static void
whepc_free(whep_client_t *c)
{
  tvh_cond_destroy(&c->cond);
  tvh_mutex_destroy(&c->lock);
  tvh_mutex_destroy(&c->flock);
  free(c->name);
  free(c->url);
  free(c->headers);
  free(c);
}

static void *
whepc_thread(void *aux)
{
  whep_client_t *c = aux;
  int delay = WHEPC_RETRY_MIN, again, stopped;
  int64_t until;

  tvh_mutex_lock(&c->lock);
  while (!whepc_quit(c)) {
    tvh_mutex_unlock(&c->lock);
    again = 0;
    if (whepc_session(c, &again))
      delay = WHEPC_RETRY_MIN;
    tvh_mutex_lock(&c->lock);
    if (whepc_quit(c))
      break;
    if (again)
      continue;
    tvhinfo(LS_WEBRTC, "whep: %s: next attempt in %d s", c->name, delay);
    until = getmonoclock() + sec2mono(delay);
    while (!whepc_quit(c) && getmonoclock() < until)
      tvh_cond_timedwait(&c->cond, &c->lock, until);
    delay = MIN(delay * 2, WHEPC_RETRY_MAX);
  }
  tvh_mutex_unlock(&c->lock);

  tvhdebug(LS_WEBRTC, "whep: %s: client ended", c->name);
  tvh_mutex_lock(&whepc_mutex);
  LIST_REMOVE(c, link);
  tvh_cond_signal(&whepc_cond, 1);
  c->ended = 1;
  stopped = c->stopped;
  tvh_mutex_unlock(&whepc_mutex);
  if (stopped)
    whepc_free(c);
  return NULL;
}

/* API ------------------------------------------------------------------ */

whep_client_t *
whep_client_start(const whep_client_conf_t *conf, const whip_sink_ops_t *ops, void *opaque)
{
  whep_client_t *c;

  c = tvh_calloc(1, sizeof(*c));
  c->name = tvh_strdup(conf->name ?: "?");
  c->url = tvh_strdup(conf->url);
  c->headers = conf->headers && conf->headers[0] ? tvh_strdup(conf->headers) : NULL;
  c->verify = conf->verify_peer ? 1 : 0;
  c->pc = c->vtr = c->atr = -1;
  c->feed.ops = ops;
  c->feed.opaque = opaque;
  tvh_mutex_init(&c->flock, NULL);
  tvh_mutex_init(&c->lock, NULL);
  tvh_cond_init(&c->cond, 1);

  tvh_mutex_lock(&whepc_mutex);
  if (!whepc_cond_ok) {
    tvh_cond_init(&whepc_cond, 1);
    whepc_cond_ok = 1;
  }
  LIST_INSERT_HEAD(&whepc_list, c, link);
  if (whepc_exit || tvh_thread_create(&c->tid, NULL, whepc_thread, c, "whepc")) {
    LIST_REMOVE(c, link);
    tvh_mutex_unlock(&whepc_mutex);
    whepc_free(c);
    return NULL;
  }
  pthread_detach(c->tid);
  tvh_mutex_unlock(&whepc_mutex);
  return c;
}

void
whep_client_stop(whep_client_t *c)
{
  int ended;

  if (c == NULL)
    return;
  tvh_mutex_lock(&c->flock);
  whip_feed_stop(&c->feed);
  c->feed.ops = NULL;
  c->feed.opaque = NULL;
  tvh_mutex_unlock(&c->flock);
  tvh_mutex_lock(&whepc_mutex);
  c->stopped = 1;
  ended = c->ended;
  if (!ended) {
    tvh_mutex_lock(&c->lock);
    c->stop = 1;
    tvh_cond_signal(&c->cond, 1);
    tvh_mutex_unlock(&c->lock);
  }
  tvh_mutex_unlock(&whepc_mutex);
  if (ended)                      /* the thread is gone (whep_client_done()) */
    whepc_free(c);
}

void
whep_client_done(void)
{
  whep_client_t *c;

  tvh_mutex_lock(&whepc_mutex);
  atomic_set(&whepc_exit, 1);
  LIST_FOREACH(c, &whepc_list, link) {
    tvh_mutex_lock(&c->lock);
    tvh_cond_signal(&c->cond, 1);
    tvh_mutex_unlock(&c->lock);
  }
  while (!LIST_EMPTY(&whepc_list))
    tvh_cond_wait(&whepc_cond, &whepc_mutex);
  tvh_mutex_unlock(&whepc_mutex);
}
