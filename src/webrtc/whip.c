/*
 *  tvheadend, WHIP (WebRTC-HTTP Ingestion Protocol, RFC 9725) server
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
 * A publisher (OBS, ffmpeg, a browser, a camera) POSTs an SDP offer to
 * /whip/<name>; the answer is returned with 201 and a Location of
 * /whip/<name>/<id> which takes PATCH (trickle ICE) and DELETE (end).
 * The media is depacketized by libdatachannel and handed to the consumer
 * which is attached to <name> (the IPTV input whip://<name>, see iptv_whip.c).
 *
 * Accepted: H.264 / H.265 video, Opus / PCMU / PCMA audio. The offer is
 * reduced to one codec per media section before libdatachannel sees it, so
 * the answer selects exactly what the consumer can process.
 *
 * Locks: whip_mutex (session and name lists) -> entry em (consumer calls).
 * ws_mutex only protects the state fields and is a leaf. Neither is held
 * while calling rtcDelete*(), which waits for running callbacks.
 */

#include "tvheadend.h"
#include "http.h"
#include "access.h"
#include "tcp.h"
#include "config.h"
#include "webrtc/whip.h"
#include "webrtc/whep_ice.h"
#include <ctype.h>
#include <rtc/rtc.h>

#define WHIP_NAME_MAX         64
#define WHIP_ID_SIZE          33
#define WHIP_GATHER_TIMEOUT   sec2mono(3)
#define WHIP_CONNECT_TIMEOUT  sec2mono(30)
#define WHIP_DISCONNECT_TO    sec2mono(10)
#define WHIP_STALE_TO         sec2mono(15)    /* connected, but no media */
#define WHIP_REPLACE_TO       sec2mono(5)     /* connected, no media: a new POST replaces it */
#define WHIP_MAX_LINES        4000

typedef struct whip_ts {
  int       init;
  int       clock;
  uint32_t  last;
  int64_t   unw, first, off, last_pts;
} whip_ts_t;

typedef struct whip_session whip_session_t;

typedef struct whip_entry {
  TAILQ_ENTRY(whip_entry) we_link;
  char                    we_name[WHIP_NAME_MAX];
  tvh_mutex_t             we_mutex;    /* consumer + session pointer */
  whip_session_t         *we_session;  /* the active publisher */
  const whip_sink_ops_t  *we_ops;
  void                   *we_opaque;
  int                     we_started;
  int                     we_got_key;
  int64_t                 we_pli;
} whip_entry_t;

struct whip_session {
  TAILQ_ENTRY(whip_session) ws_link;
  char             ws_id[WHIP_ID_SIZE];
  char            *ws_user;
  whip_entry_t    *ws_entry;
  int              ws_pc, ws_vtr, ws_atr;
  whip_stream_info_t ws_info;
  char             ws_mid0[32];
  int64_t          ws_created, ws_t0;

  tvh_mutex_t      ws_mutex;
  tvh_cond_t       ws_cond;
  rtcState         ws_state;
  int              ws_gathered, ws_connected, ws_closing;
  int64_t          ws_disconnected;
  int64_t          ws_last_media;
  uint64_t         ws_vframes, ws_aframes, ws_vbytes, ws_abytes;
  whip_ts_t        ws_vts, ws_ats;
};

static TAILQ_HEAD(, whip_entry)   whip_entries  = TAILQ_HEAD_INITIALIZER(whip_entries);
static TAILQ_HEAD(, whip_session) whip_sessions = TAILQ_HEAD_INITIALIZER(whip_sessions);
static tvh_mutex_t whip_mutex;
static tvh_cond_t  whip_cond;
static pthread_t   whip_tid;
static int         whip_running, whip_exit;

/* names ---------------------------------------------------------------- */

static int
whip_name_ok(const char *n)
{
  size_t l = n ? strlen(n) : 0, i;

  if (l == 0 || l >= WHIP_NAME_MAX)
    return 0;
  for (i = 0; i < l; i++)
    if (!isalnum((unsigned char)n[i]) && n[i] != '.' && n[i] != '_' && n[i] != '-')
      return 0;
  return 1;
}

/* whip_mutex held */
static whip_entry_t *
whip_entry_find(const char *name, int create)
{
  whip_entry_t *e;

  TAILQ_FOREACH(e, &whip_entries, we_link)
    if (strcmp(e->we_name, name) == 0)
      return e;
  if (!create)
    return NULL;
  e = tvh_calloc(1, sizeof(*e));
  strlcpy(e->we_name, name, sizeof(e->we_name));
  tvh_mutex_init(&e->we_mutex, NULL);
  TAILQ_INSERT_TAIL(&whip_entries, e, we_link);
  return e;
}

/* SDP ------------------------------------------------------------------ */

typedef struct {
  const char *p;
  size_t      n;
} whip_line_t;

static int
whip_line_is(const whip_line_t *l, const char *prefix)
{
  size_t pl = strlen(prefix);
  return l->n >= pl && strncmp(l->p, prefix, pl) == 0;
}

/* the payload type number following the prefix (a=rtpmap: ...), -1 none */
static int
whip_line_pt(const whip_line_t *l, size_t off)
{
  size_t i = off;
  int v = 0, any = 0;

  while (i < l->n && l->p[i] >= '0' && l->p[i] <= '9') {
    v = v * 10 + (l->p[i] - '0');
    i++;
    any = 1;
  }
  return any ? v : -1;
}

static int
whip_codec_match(const whip_line_t *l, const char *name)
{
  /* a=rtpmap:<pt> <name>/<rate> */
  size_t i = 9, nl = strlen(name);

  while (i < l->n && l->p[i] != ' ')
    i++;
  i++;
  return i + nl < l->n && strncasecmp(l->p + i, name, nl) == 0 && l->p[i + nl] == '/';
}

/*
 * Reduces every audio/video section to one payload type. Returns the new SDP
 * (malloc'd) or NULL with the reason in err.
 */
static char *
whip_sdp_filter(const char *offer, whip_stream_info_t *info, char *mid0, size_t mid0size,
                char *err, size_t errsize)
{
  whip_line_t *ln;
  int nl = 0, i, j, sec = -1, nsec = 0;
  struct { int first, last, kind, pt; } secs[16];
  const char *p = offer, *e;
  char *out = NULL;
  size_t olen = 0;
  int drop_ssrc_group;

  ln = malloc(sizeof(*ln) * WHIP_MAX_LINES);
  if (ln == NULL)
    return NULL;
  while (*p && nl < WHIP_MAX_LINES) {
    e = strchr(p, '\n');
    if (e == NULL)
      e = p + strlen(p);
    ln[nl].p = p;
    ln[nl].n = e - p;
    if (ln[nl].n && p[ln[nl].n - 1] == '\r')
      ln[nl].n--;
    if (ln[nl].n)
      nl++;
    p = *e ? e + 1 : e;
  }
  memset(info, 0, sizeof(*info));
  mid0[0] = '\0';
  secs[0].first = -1;

  for (i = 0; i < nl; i++) {
    if (whip_line_is(&ln[i], "m=")) {
      if (nsec >= 16) {
        snprintf(err, errsize, "too many media sections");
        goto fail;
      }
      sec = nsec++;
      secs[sec].first = i;
      secs[sec].kind = whip_line_is(&ln[i], "m=video ") ? 1 :
                       whip_line_is(&ln[i], "m=audio ") ? 2 : 0;
      secs[sec].pt = -1;
    }
    if (sec >= 0)
      secs[sec].last = i;
  }

  /* the choice per section */
  for (j = 0; j < nsec; j++) {
    int best = -1, bestscore = 0;

    if (secs[j].kind == 0)
      continue;
    for (i = secs[j].first + 1; i <= secs[j].last; i++) {
      int pt, score = 0, codec = 0;

      if (!whip_line_is(&ln[i], "a=rtpmap:"))
        continue;
      pt = whip_line_pt(&ln[i], 9);
      if (pt < 0)
        continue;
      if (secs[j].kind == 1) {
        if (whip_codec_match(&ln[i], "H264")) {
          codec = WHIP_V_H264; score = 10;
          for (int k = secs[j].first + 1; k <= secs[j].last; k++)
            if (whip_line_is(&ln[k], "a=fmtp:") && whip_line_pt(&ln[k], 7) == pt) {
              char s[512];
              size_t sl = MIN(ln[k].n, sizeof(s) - 1);

              memcpy(s, ln[k].p, sl);
              s[sl] = '\0';
              if (strstr(s, "packetization-mode=1"))
                score += 5;
            }
        } else if (whip_codec_match(&ln[i], "H265")) {
          codec = WHIP_V_H265; score = 4;
        }
      } else {
        if (whip_codec_match(&ln[i], "opus")) {
          codec = WHIP_A_OPUS; score = 10;
        } else if (whip_codec_match(&ln[i], "PCMU")) {
          codec = WHIP_A_PCMU; score = 5;
        } else if (whip_codec_match(&ln[i], "PCMA")) {
          codec = WHIP_A_PCMA; score = 4;
        }
      }
      if (codec && score > bestscore) {
        bestscore = score;
        best = pt;
        if (secs[j].kind == 1) info->vcodec = codec; else info->acodec = codec;
      }
    }
    if (best < 0) {
      snprintf(err, errsize, "no supported %s codec (H.264/H.265 and Opus/PCMU/PCMA are)",
               secs[j].kind == 1 ? "video" : "audio");
      goto fail;
    }
    secs[j].pt = best;
  }
  if (info->vcodec == WHIP_V_NONE && info->acodec == WHIP_A_NONE) {
    snprintf(err, errsize, "no audio or video in the offer");
    goto fail;
  }
  info->arate = info->acodec == WHIP_A_OPUS ? 48000 : 8000;
  info->achannels = info->acodec == WHIP_A_OPUS ? 2 : 1;

  /* output */
  out = malloc(strlen(offer) + 64);
  if (out == NULL)
    goto fail;
  sec = -1;
  for (i = 0; i < nl; i++) {
    int skip = 0;

    if (whip_line_is(&ln[i], "m="))
      sec++;
    if (sec >= 0 && secs[sec].kind && secs[sec].pt >= 0) {
      if (whip_line_is(&ln[i], "m=")) {
        /* m=<media> <port> <proto> <pt> ...: keep the first three fields */
        size_t k = 0;
        int sp = 0;

        while (k < ln[i].n && sp < 3) {
          if (ln[i].p[k] == ' ')
            sp++;
          k++;
        }
        memcpy(out + olen, ln[i].p, k);
        olen += k;
        olen += sprintf(out + olen, "%d\r\n", secs[sec].pt);
        continue;
      }
      if (whip_line_is(&ln[i], "a=rtpmap:") || whip_line_is(&ln[i], "a=fmtp:") ||
          whip_line_is(&ln[i], "a=rtcp-fb:")) {
        size_t off = whip_line_is(&ln[i], "a=rtpmap:") ? 9 : whip_line_is(&ln[i], "a=fmtp:") ? 7 : 10;
        int pt = whip_line_pt(&ln[i], off);

        if (pt >= 0 && pt != secs[sec].pt)
          skip = 1;
      }
    }
    drop_ssrc_group = whip_line_is(&ln[i], "a=ssrc-group:");
    if (sec >= 0 && mid0[0] == '\0' && whip_line_is(&ln[i], "a=mid:") && ln[i].n - 6 < mid0size) {
      memcpy(mid0, ln[i].p + 6, ln[i].n - 6);
      mid0[ln[i].n - 6] = '\0';
    }
    if (skip || drop_ssrc_group)
      continue;
    memcpy(out + olen, ln[i].p, ln[i].n);
    olen += ln[i].n;
    out[olen++] = '\r';
    out[olen++] = '\n';
  }
  out[olen] = '\0';
  free(ln);
  return out;

fail:
  free(out);
  free(ln);
  return NULL;
}

/* timestamps ----------------------------------------------------------- */

/* RTP timestamp to microseconds on the clock of the session */
static int64_t
whip_pts(whip_ts_t *t, uint32_t ts, int64_t arrival)
{
  int64_t rel, cand, pts;

  if (!t->init) {
    t->init = 1;
    t->unw = t->first = ts;
    t->last = ts;
    t->off = INT64_MAX;
  } else {
    t->unw += (int32_t)(ts - t->last);
    t->last = ts;
  }
  rel = (t->unw - t->first) * 1000000LL / t->clock;
  /* the offset of the (late) arrival to the sender clock: the smallest one is the best */
  cand = arrival - rel;
  if (cand < t->off)
    t->off = cand;
  pts = rel + t->off;
  if (pts < t->last_pts)
    pts = t->last_pts;
  t->last_pts = pts;
  return pts;
}

static int
whip_is_key(int vcodec, const uint8_t *d, size_t n)
{
  size_t i;

  for (i = 0; i + 4 < n; i++) {
    if (d[i] || d[i + 1] || d[i + 2] != 1)
      continue;
    if (vcodec == WHIP_V_H264) {
      int t = d[i + 3] & 0x1f;
      if (t == 5)
        return 1;
    } else {
      int t = (d[i + 3] >> 1) & 0x3f;
      if (t >= 16 && t <= 21)
        return 1;
    }
    i += 2;
  }
  return 0;
}

/* libdatachannel callbacks --------------------------------------------- */

static void
whip_cb_state(int pc, rtcState state, void *ptr)
{
  whip_session_t *ws = ptr;

  tvh_mutex_lock(&ws->ws_mutex);
  ws->ws_state = state;
  if (state == RTC_CONNECTED) {
    ws->ws_connected = 1;
    ws->ws_disconnected = 0;
    ws->ws_last_media = getmonoclock();
  } else if (state == RTC_DISCONNECTED) {
    ws->ws_disconnected = getmonoclock();
  } else if (state == RTC_FAILED || state == RTC_CLOSED) {
    ws->ws_closing = 1;
  }
  tvhtrace(LS_WEBRTC, "whip: session %s: state %d", ws->ws_id, state);
  tvh_mutex_unlock(&ws->ws_mutex);
  if (state == RTC_FAILED || state == RTC_CLOSED) {
    tvh_mutex_lock(&whip_mutex);
    tvh_cond_signal(&whip_cond, 1);
    tvh_mutex_unlock(&whip_mutex);
  }
}

static void
whip_cb_gathering(int pc, rtcGatheringState state, void *ptr)
{
  whip_session_t *ws = ptr;

  if (state != RTC_GATHERING_COMPLETE)
    return;
  tvh_mutex_lock(&ws->ws_mutex);
  ws->ws_gathered = 1;
  tvh_cond_signal(&ws->ws_cond, 1);
  tvh_mutex_unlock(&ws->ws_mutex);
}

static void
whip_cb_frame(int tr, const char *data, int size, const rtcFrameInfo *fi, void *ptr)
{
  whip_session_t *ws = ptr;
  whip_entry_t *e = ws->ws_entry;
  int video = (tr == ws->ws_vtr), key = 0;
  int64_t now = getmonoclock(), pts;

  if (size <= 0)
    return;
  tvh_mutex_lock(&ws->ws_mutex);
  ws->ws_last_media = now;
  if (video) {
    ws->ws_vframes++;
    ws->ws_vbytes += size;
  } else {
    ws->ws_aframes++;
    ws->ws_abytes += size;
  }
  pts = whip_pts(video ? &ws->ws_vts : &ws->ws_ats, fi->timestamp, now - ws->ws_t0);
  tvh_mutex_unlock(&ws->ws_mutex);

  tvh_mutex_lock(&e->we_mutex);
  if (e->we_session != ws || e->we_ops == NULL)
    goto out;
  if (!e->we_started) {
    if (e->we_ops->start(e->we_opaque, &ws->ws_info))
      goto out;
    e->we_started = 1;
    e->we_got_key = ws->ws_info.vcodec == WHIP_V_NONE;
  }
  if (video) {
    key = whip_is_key(ws->ws_info.vcodec, (const uint8_t *)data, size);
    if (!e->we_got_key) {
      if (!key) {
        if (now - e->we_pli > sec2mono(1)) {
          e->we_pli = now;
          rtcRequestKeyframe(tr);
        }
        goto out;
      }
      e->we_got_key = 1;
    }
    e->we_ops->video(e->we_opaque, (const uint8_t *)data, size, pts, key);
  } else if (e->we_got_key) {
    e->we_ops->audio(e->we_opaque, (const uint8_t *)data, size, pts);
  }
out:
  tvh_mutex_unlock(&e->we_mutex);
}

static void
whip_cb_track(int pc, int tr, void *ptr)
{
  whip_session_t *ws = ptr;
  char desc[2048];
  int video;

  if (rtcGetTrackDescription(tr, desc, sizeof(desc)) < 0)
    return;
  video = strncmp(desc, "m=video", 7) == 0;
  if (!video && strncmp(desc, "m=audio", 7))
    return;
  rtcSetUserPointer(tr, ws);
  if (video) {
    ws->ws_vtr = tr;
    if (ws->ws_info.vcodec == WHIP_V_H265)
      rtcSetH265Depacketizer(tr, RTC_NAL_SEPARATOR_LONG_START_SEQUENCE);
    else
      rtcSetH264Depacketizer(tr, RTC_NAL_SEPARATOR_LONG_START_SEQUENCE);
  } else {
    ws->ws_atr = tr;
    switch (ws->ws_info.acodec) {
    case WHIP_A_PCMU: rtcSetPCMUDepacketizer(tr); break;
    case WHIP_A_PCMA: rtcSetPCMADepacketizer(tr); break;
    default:          rtcSetOpusDepacketizer(tr); break;
    }
  }
  rtcChainRtcpReceivingSession(tr);
  rtcSetFrameCallback(tr, whip_cb_frame);
  tvhtrace(LS_WEBRTC, "whip: session %s: %s track", ws->ws_id, video ? "video" : "audio");
}

/* sessions ------------------------------------------------------------- */

/* detaches the session from its name and informs the consumer */
static void
whip_session_unpublish(whip_session_t *ws)
{
  whip_entry_t *e = ws->ws_entry;

  tvh_mutex_lock(&e->we_mutex);
  if (e->we_session == ws) {
    e->we_session = NULL;
    if (e->we_started && e->we_ops)
      e->we_ops->stop(e->we_opaque);
    e->we_started = 0;
  }
  tvh_mutex_unlock(&e->we_mutex);
}

static void
whip_session_destroy(whip_session_t *ws)
{
  whip_session_unpublish(ws);
  if (ws->ws_vtr > 0)
    rtcDeleteTrack(ws->ws_vtr);
  if (ws->ws_atr > 0)
    rtcDeleteTrack(ws->ws_atr);
  if (ws->ws_pc > 0)
    rtcDeletePeerConnection(ws->ws_pc);
  tvhinfo(LS_WEBRTC, "whip: session %s '%s' ended: video %"PRIu64" frames/%"PRIu64" bytes, "
          "audio %"PRIu64" frames/%"PRIu64" bytes", ws->ws_id, ws->ws_entry->we_name,
          ws->ws_vframes, ws->ws_vbytes, ws->ws_aframes, ws->ws_abytes);
  tvh_mutex_destroy(&ws->ws_mutex);
  tvh_cond_destroy(&ws->ws_cond);
  free(ws->ws_user);
  free(ws);
}

static void *
whip_thread(void *aux)
{
  TAILQ_HEAD(, whip_session) victims = TAILQ_HEAD_INITIALIZER(victims);
  whip_session_t *ws, *next;
  int64_t now;
  int dead;

  tvh_mutex_lock(&whip_mutex);
  while (!whip_exit) {
    tvh_cond_timedwait(&whip_cond, &whip_mutex, getmonoclock() + ms2mono(500));
    if (whip_exit)
      break;
    now = getmonoclock();
    for (ws = TAILQ_FIRST(&whip_sessions); ws; ws = next) {
      next = TAILQ_NEXT(ws, ws_link);
      tvh_mutex_lock(&ws->ws_mutex);
      dead = ws->ws_closing;
      if (!dead && ws->ws_disconnected && now - ws->ws_disconnected > WHIP_DISCONNECT_TO) {
        tvhinfo(LS_WEBRTC, "whip: session %s: disconnected for more than 10 s", ws->ws_id);
        dead = 1;
      }
      if (!dead && ws->ws_connected && now - ws->ws_last_media > WHIP_STALE_TO) {
        tvhinfo(LS_WEBRTC, "whip: session %s: no media for more than 15 s", ws->ws_id);
        dead = 1;
      }
      if (!dead && !ws->ws_connected && now - ws->ws_created > WHIP_CONNECT_TIMEOUT) {
        tvhinfo(LS_WEBRTC, "whip: session %s: no connection established", ws->ws_id);
        dead = 1;
      }
      tvh_mutex_unlock(&ws->ws_mutex);
      if (dead) {
        TAILQ_REMOVE(&whip_sessions, ws, ws_link);
        TAILQ_INSERT_TAIL(&victims, ws, ws_link);
      }
    }
    while ((ws = TAILQ_FIRST(&victims)) != NULL) {
      TAILQ_REMOVE(&victims, ws, ws_link);
      tvh_mutex_unlock(&whip_mutex);
      whip_session_destroy(ws);
      tvh_mutex_lock(&whip_mutex);
    }
  }
  tvh_mutex_unlock(&whip_mutex);
  return NULL;
}

/* HTTP ----------------------------------------------------------------- */

static void
whip_reply(http_connection_t *hc, int rc, const char *content, const char *location,
           const char *link)
{
  size_t size = hc->hc_reply.hq_size;
  http_arg_list_t args;

  TAILQ_INIT(&args);
  if (link && link[0])
    http_arg_set(&args, "Link", link);
  if (config.cors_origin && config.cors_origin[0])
    http_arg_set(&args, "Access-Control-Expose-Headers", "Location, Link");
  http_send_begin(hc);
  http_send_header(hc, rc, content, size ? (int64_t)size : INT64_MIN,
                   NULL, location, 0, NULL, NULL, &args);
  http_arg_flush(&args);
  if (!hc->hc_no_output && size)
    tcp_write_queue(hc->hc_fd, &hc->hc_reply);
  http_send_end(hc);
}

int
whip_http_options(http_connection_t *hc)
{
  whep_ice_server_t srv[WHEP_ICE_MAX];
  char *link = NULL;
  int n;

  if (!http_access_verify(hc, ACCESS_WHIP_PUBLISH)) {
    n = whep_ice_current("whip", srv, WHEP_ICE_MAX);
    link = n > 0 ? whep_ice_link(srv, n) : NULL;
  }
  whip_reply(hc, HTTP_STATUS_OK, NULL, NULL, link);
  free(link);
  return 0;
}

static const char *
whip_user(http_connection_t *hc)
{
  const char *u = http_username(hc);
  return u ?: "";
}

static int
whip_post(http_connection_t *hc, const char *name)
{
  whip_session_t *ws = NULL, *old = NULL, *o;
  whip_entry_t *e;
  rtcConfiguration cfg;
  whep_ice_server_t srv[WHEP_ICE_MAX];
  static __thread char ice_buf[WHEP_ICE_MAX][420];
  const char *ice[WHEP_ICE_MAX], *ct;
  char *sdp = NULL, *answer = NULL, *link = NULL, err[160] = "";
  char location[160], mid0[32];
  uint8_t id[16];
  int rc = HTTP_STATUS_INTERNAL, r, n, k, size;
  int64_t until;

  ct = http_arg_get(&hc->hc_args, "Content-Type");
  if (ct == NULL || strncasecmp(ct, "application/sdp", 15))
    return HTTP_STATUS_UNSUPPORTED;
  if (hc->hc_post_data == NULL || hc->hc_post_len == 0)
    return HTTP_STATUS_BAD_REQUEST;

  ws = tvh_calloc(1, sizeof(*ws));
  sdp = whip_sdp_filter(hc->hc_post_data, &ws->ws_info, mid0, sizeof(mid0), err, sizeof(err));
  if (sdp == NULL) {
    tvhwarn(LS_WEBRTC, "whip: '%s' from %s: %s", name, hc->hc_peer_ipstr,
            err[0] ? err : "invalid offer");
    free(ws);
    return err[0] ? HTTP_STATUS_NOT_ACCEPTABLE : HTTP_STATUS_BAD_REQUEST;
  }
  strlcpy(ws->ws_mid0, mid0, sizeof(ws->ws_mid0));

  /* one publisher per name */
  tvh_mutex_lock(&whip_mutex);
  e = whip_entry_find(name, 1);
  TAILQ_FOREACH(o, &whip_sessions, ws_link) {
    int busy;

    if (o->ws_entry != e)
      continue;
    tvh_mutex_lock(&o->ws_mutex);
    busy = !o->ws_closing && !o->ws_disconnected &&
           (o->ws_connected ? getmonoclock() - o->ws_last_media < WHIP_REPLACE_TO
                            : getmonoclock() - o->ws_created < WHIP_CONNECT_TIMEOUT);
    tvh_mutex_unlock(&o->ws_mutex);
    if (busy) {
      tvh_mutex_unlock(&whip_mutex);
      tvhwarn(LS_WEBRTC, "whip: '%s' from %s: already published (409)", name, hc->hc_peer_ipstr);
      free(sdp);
      free(ws);
      return HTTP_STATUS_CONFLICT;
    }
    old = o;
    break;
  }
  if (old)
    TAILQ_REMOVE(&whip_sessions, old, ws_link);
  tvh_mutex_unlock(&whip_mutex);
  if (old) {
    tvhinfo(LS_WEBRTC, "whip: '%s': session %s replaced by a new publisher", name, old->ws_id);
    whip_session_destroy(old);
  }

  uuid_random(id, sizeof(id));
  bin2hex(ws->ws_id, sizeof(ws->ws_id), id, sizeof(id));
  ws->ws_user = tvh_strdup(whip_user(hc));
  ws->ws_entry = e;
  ws->ws_pc = ws->ws_vtr = ws->ws_atr = -1;
  ws->ws_created = getmonoclock();
  ws->ws_t0 = ws->ws_created;
  ws->ws_vts.clock = 90000;
  ws->ws_ats.clock = ws->ws_info.arate;
  tvh_mutex_init(&ws->ws_mutex, NULL);
  tvh_cond_init(&ws->ws_cond, 1);

  memset(&cfg, 0, sizeof(cfg));
  cfg.disableAutoNegotiation = true;
  cfg.srtpProfiles = "SRTP_AEAD_AES_256_GCM:SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80";
  n = whep_ice_current("whip", srv, WHEP_ICE_MAX);
  for (k = 0; k < n; k++) {
    whep_ice_rtc(&srv[k], ice_buf[k], sizeof(ice_buf[k]));
    ice[k] = ice_buf[k];
  }
  cfg.iceServers = n > 0 ? ice : NULL;
  cfg.iceServersCount = n;
  ws->ws_pc = rtcCreatePeerConnection(&cfg);
  if (ws->ws_pc < 0) {
    tvherror(LS_WEBRTC, "whip: rtcCreatePeerConnection failed: %d", ws->ws_pc);
    ws->ws_pc = -1;
    goto fail;
  }
  rtcSetUserPointer(ws->ws_pc, ws);
  rtcSetStateChangeCallback(ws->ws_pc, whip_cb_state);
  rtcSetGatheringStateChangeCallback(ws->ws_pc, whip_cb_gathering);
  rtcSetTrackCallback(ws->ws_pc, whip_cb_track);

  /* publish before the media can arrive */
  tvh_mutex_lock(&e->we_mutex);
  e->we_session = ws;
  e->we_started = 0;
  tvh_mutex_unlock(&e->we_mutex);

  if (rtcSetRemoteDescription(ws->ws_pc, sdp, "offer") < 0) {
    tvhwarn(LS_WEBRTC, "whip: '%s' from %s: the offer was refused", name, hc->hc_peer_ipstr);
    rc = HTTP_STATUS_BAD_REQUEST;
    goto fail;
  }
  if (rtcSetLocalDescription(ws->ws_pc, "answer") < 0) {
    tvherror(LS_WEBRTC, "whip: unable to create the answer");
    goto fail;
  }

  /* the answer carries the candidates (no trickle from our side) */
  until = getmonoclock() + WHIP_GATHER_TIMEOUT;
  tvh_mutex_lock(&ws->ws_mutex);
  while (!ws->ws_gathered && !ws->ws_closing && getmonoclock() < until)
    tvh_cond_timedwait(&ws->ws_cond, &ws->ws_mutex, until);
  tvh_mutex_unlock(&ws->ws_mutex);

  size = 16384;
  answer = malloc(size);
  r = rtcGetLocalDescription(ws->ws_pc, answer, size);
  if (r < 0) {
    tvherror(LS_WEBRTC, "whip: no local description");
    goto fail;
  }

  tvh_mutex_lock(&whip_mutex);
  TAILQ_INSERT_TAIL(&whip_sessions, ws, ws_link);
  tvh_mutex_unlock(&whip_mutex);

  tvhinfo(LS_WEBRTC, "whip: session %s: '%s' published by '%s' from %s: video %s audio %s",
          ws->ws_id, name, ws->ws_user, hc->hc_peer_ipstr,
          ws->ws_info.vcodec == WHIP_V_H265 ? "H265" : ws->ws_info.vcodec ? "H264" : "no",
          ws->ws_info.acodec == WHIP_A_OPUS ? "Opus" : ws->ws_info.acodec == WHIP_A_PCMU ? "PCMU" :
          ws->ws_info.acodec == WHIP_A_PCMA ? "PCMA" : "no");

  snprintf(location, sizeof(location), "%s/whip/%s/%s", tvheadend_webroot ?: "", name, ws->ws_id);
  htsbuf_append_str(&hc->hc_reply, answer);
  n = whep_ice_current("whip", srv, WHEP_ICE_MAX);
  link = n > 0 ? whep_ice_link(srv, n) : NULL;
  whip_reply(hc, HTTP_STATUS_CREATED, "application/sdp", location, link);
  free(link);
  free(answer);
  free(sdp);
  return 0;

fail:
  free(answer);
  free(sdp);
  whip_session_destroy(ws);
  return rc;
}

static int
whip_patch(http_connection_t *hc, whip_session_t *ws)
{
  char *body, *line, *save = NULL;
  const char *mid;
  char midbuf[40] = "";
  int ncand = 0, restart = 0;

  if (hc->hc_post_data == NULL || hc->hc_post_len == 0)
    return HTTP_STATUS_BAD_REQUEST;
  body = tvh_strdupa(hc->hc_post_data);
  for (line = strtok_r(body, "\r\n", &save); line; line = strtok_r(NULL, "\r\n", &save)) {
    if (strncmp(line, "a=mid:", 6) == 0)
      strlcpy(midbuf, line + 6, sizeof(midbuf));
    else if (strncmp(line, "a=ice-ufrag:", 12) == 0)
      restart = 1;
  }
  if (restart)
    return HTTP_STATUS_NOT_IMPLEMENTED;       /* ICE restart is optional in RFC 9725 */
  mid = midbuf[0] ? midbuf : ws->ws_mid0;
  body = tvh_strdupa(hc->hc_post_data);
  for (line = strtok_r(body, "\r\n", &save); line; line = strtok_r(NULL, "\r\n", &save)) {
    if (strncmp(line, "a=candidate:", 12) == 0) {
      if (rtcAddRemoteCandidate(ws->ws_pc, line + 2, mid) >= 0)
        ncand++;
    }
  }
  tvhtrace(LS_WEBRTC, "whip: session %s: %d trickled candidates", ws->ws_id, ncand);
  whip_reply(hc, HTTP_STATUS_NO_CONTENT, NULL, NULL, NULL);
  return 0;
}

static int
whip_request(http_connection_t *hc, const char *remain, void *opaque)
{
  char *name, *id, *s;
  whip_session_t *ws;
  int rc = 0;

  if (remain == NULL || remain[0] == '\0')
    return HTTP_STATUS_NOT_FOUND;
  name = tvh_strdupa(remain);
  http_deescape(name);
  id = strchr(name, '/');
  if (id)
    *id++ = '\0';
  if (!whip_name_ok(name))
    return HTTP_STATUS_NOT_FOUND;

  if (hc->hc_cmd == HTTP_CMD_POST && (id == NULL || id[0] == '\0'))
    return whip_post(hc, name);

  if (id == NULL || id[0] == '\0' || (s = strchr(id, '/')) != NULL)
    return HTTP_STATUS_NOT_ALLOWED;
  if (hc->hc_cmd != HTTP_CMD_DELETE && hc->hc_cmd != HTTP_CMD_PATCH)
    return HTTP_STATUS_NOT_ALLOWED;

  tvh_mutex_lock(&whip_mutex);
  TAILQ_FOREACH(ws, &whip_sessions, ws_link)
    if (strcmp(ws->ws_id, id) == 0 && strcmp(ws->ws_entry->we_name, name) == 0)
      break;
  if (ws == NULL)
    rc = HTTP_STATUS_NOT_FOUND;
  else if (strcmp(ws->ws_user, whip_user(hc)))
    rc = HTTP_STATUS_FORBIDDEN;
  else if (hc->hc_cmd == HTTP_CMD_DELETE)
    TAILQ_REMOVE(&whip_sessions, ws, ws_link);
  else
    rc = whip_patch(hc, ws);               /* the session cannot go away: whip_mutex is held */
  tvh_mutex_unlock(&whip_mutex);
  if (rc || hc->hc_cmd == HTTP_CMD_PATCH)
    return rc;

  tvhinfo(LS_WEBRTC, "whip: session %s: deleted by %s", ws->ws_id, hc->hc_peer_ipstr);
  whip_session_destroy(ws);
  whip_reply(hc, HTTP_STATUS_OK, NULL, NULL, NULL);
  return 0;
}

/* consumer ------------------------------------------------------------- */

int
whip_sink_attach(const char *name, const whip_sink_ops_t *ops, void *opaque)
{
  whip_entry_t *e;
  whip_session_t *ws;
  int r = 0, tr = -1;

  if (!whip_name_ok(name))
    return -1;
  tvh_mutex_lock(&whip_mutex);
  e = whip_entry_find(name, 1);
  tvh_mutex_lock(&e->we_mutex);
  if (e->we_ops)
    r = -1;
  else {
    e->we_ops = ops;
    e->we_opaque = opaque;
    e->we_started = 0;
    e->we_got_key = 0;
    ws = e->we_session;
    if (ws)
      tr = ws->ws_vtr;
  }
  tvh_mutex_unlock(&e->we_mutex);
  tvh_mutex_unlock(&whip_mutex);
  if (tr > 0)
    rtcRequestKeyframe(tr);       /* a publisher is live: start at the next key frame */
  return r;
}

void
whip_sink_detach(const char *name, void *opaque)
{
  whip_entry_t *e;

  tvh_mutex_lock(&whip_mutex);
  e = whip_entry_find(name, 0);
  if (e) {
    tvh_mutex_lock(&e->we_mutex);
    if (e->we_opaque == opaque) {
      if (e->we_started && e->we_ops)
        e->we_ops->stop(e->we_opaque);
      e->we_ops = NULL;
      e->we_opaque = NULL;
      e->we_started = 0;
    }
    tvh_mutex_unlock(&e->we_mutex);
  }
  tvh_mutex_unlock(&whip_mutex);
}

/* init/done ------------------------------------------------------------ */

void
whip_init(void)
{
  http_path_t *hp;

  tvh_mutex_init(&whip_mutex, NULL);
  tvh_cond_init(&whip_cond, 1);
  whip_exit = 0;
  whip_running = 1;
  tvh_thread_create(&whip_tid, NULL, whip_thread, NULL, "whip");
  hp = http_path_add("/whip", NULL, whip_request, ACCESS_WHIP_PUBLISH);
  hp->hp_flags |= HTTP_PATH_QUERY_ARGS | HTTP_PATH_BEARER;
}

void
whip_done(void)
{
  whip_session_t *ws;
  whip_entry_t *e;

  if (!whip_running)
    return;
  tvh_mutex_lock(&whip_mutex);
  whip_exit = 1;
  tvh_cond_signal(&whip_cond, 1);
  tvh_mutex_unlock(&whip_mutex);
  pthread_join(whip_tid, NULL);

  tvh_mutex_lock(&whip_mutex);
  whip_running = 0;
  while ((ws = TAILQ_FIRST(&whip_sessions)) != NULL) {
    TAILQ_REMOVE(&whip_sessions, ws, ws_link);
    tvh_mutex_unlock(&whip_mutex);
    whip_session_destroy(ws);
    tvh_mutex_lock(&whip_mutex);
  }
  while ((e = TAILQ_FIRST(&whip_entries)) != NULL) {
    TAILQ_REMOVE(&whip_entries, e, we_link);
    tvh_mutex_destroy(&e->we_mutex);
    free(e);
  }
  tvh_mutex_unlock(&whip_mutex);
}
