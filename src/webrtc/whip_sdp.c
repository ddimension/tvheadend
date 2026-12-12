/*
 *  tvheadend, WHIP: reduction of the publisher's SDP offer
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

/* Standalone on purpose (no tvheadend headers): it is unit tested, see
 * support/test/whip_sdp_test.c */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "webrtc/whip.h"

#define WHIP_MAX_LINES        4000
#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif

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
char *
whip_sdp_filter(const char *offer, whip_stream_info_t *info, char *mid0, size_t mid0size,
                char *err, size_t errsize)
{
  whip_line_t *ln;
  int nl = 0, i, j, sec = -1, nsec = 0;
  struct { int first, last, kind, pt; } secs[16] = { { 0 } };
  const char *p = offer, *e;
  char *out = NULL;
  size_t olen = 0, ocap;
  int drop_ssrc_group;

  ln = malloc(sizeof(*ln) * WHIP_MAX_LINES);
  if (ln == NULL)
    return NULL;
  while (*p) {
    if (nl >= WHIP_MAX_LINES) {
      snprintf(err, errsize, "offer too long");
      goto fail;
    }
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
  /*
   * Every kept line is written as <text>CRLF. A line of the offer is at
   * least its text plus a terminator, except the last one: text + 2 is at
   * most (offer bytes of the line) + 2 for each of the nl lines. The m=
   * rewrite can add up to 11 digits to a line with fewer than three blanks.
   * ocap is the exact upper bound; each write is checked against it anyway.
   */
  ocap = strlen(offer) + (size_t)nl * (2 + 12) + 64;
  out = malloc(ocap);
  if (out == NULL) {
    snprintf(err, errsize, "out of memory");
    goto fail;
  }
  sec = -1;
  for (i = 0; i < nl; i++) {
    int skip = 0;

    if (whip_line_is(&ln[i], "m=") && sec + 1 < nsec)    /* always: the same m= lines as above */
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
        if (olen + k + 16 > ocap)
          goto toolong;
        memcpy(out + olen, ln[i].p, k);
        olen += k;
        olen += snprintf(out + olen, ocap - olen, "%d\r\n", secs[sec].pt);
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
    if (olen + ln[i].n + 3 > ocap)
      goto toolong;
    memcpy(out + olen, ln[i].p, ln[i].n);
    olen += ln[i].n;
    out[olen++] = '\r';
    out[olen++] = '\n';
  }
  out[olen] = '\0';
  free(ln);
  return out;

toolong:
  snprintf(err, errsize, "internal error: SDP buffer");
fail:
  free(out);
  free(ln);
  return NULL;
}

