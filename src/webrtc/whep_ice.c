/*
 *  tvheadend, WHEP: ICE (STUN/TURN) servers of the configuration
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

#include "tvheadend.h"
#include "config.h"
#include "whep_ice.h"
#include <ctype.h>

void
whep_hmac_sha1(const uint8_t *key, size_t keylen, const uint8_t *msg, size_t msglen,
               uint8_t out[20])
{
  uint8_t k[64], ipad[64], opad[64], inner[20];
  size_t i;

  memset(k, 0, sizeof(k));
  if (keylen > sizeof(k))
    sha1_calc(k, key, keylen, NULL, 0);
  else
    memcpy(k, key, keylen);
  for (i = 0; i < 64; i++) {
    ipad[i] = k[i] ^ 0x36;
    opad[i] = k[i] ^ 0x5c;
  }
  sha1_calc(inner, ipad, sizeof(ipad), msg, msglen);
  sha1_calc(out, opad, sizeof(opad), inner, sizeof(inner));
}

static int
whep_ice_is_turn(const char *url)
{
  return strncasecmp(url, "turn:", 5) == 0 || strncasecmp(url, "turns:", 6) == 0;
}

int
whep_ice_parse(const char *lines, const char *secret, unsigned ttl, const char *name, time_t now,
               whep_ice_server_t *out, int max)
{
  char *buf, *line, *save = NULL, *tok[3], *s;
  int n = 0, nt;

  if (lines == NULL || lines[0] == '\0')
    return 0;
  buf = tvh_strdupa(lines);
  for (line = strtok_r(buf, "\r\n", &save); line && n < max; line = strtok_r(NULL, "\r\n", &save)) {
    nt = 0;
    s = line;
    while (*s == ' ' || *s == '\t')
      s++;
    if (*s == '\0' || *s == '#')
      continue;
    while (nt < 3 && *s) {
      tok[nt++] = s;
      while (*s && *s != ' ' && *s != '\t')
        s++;
      if (*s)
        *s++ = '\0';
      while (*s == ' ' || *s == '\t')
        s++;
    }
    if (strncasecmp(tok[0], "stun:", 5) && strncasecmp(tok[0], "stuns:", 6) && !whep_ice_is_turn(tok[0]))
      continue;
    memset(&out[n], 0, sizeof(out[n]));
    strlcpy(out[n].url, tok[0], sizeof(out[n].url));
    out[n].turn = whep_ice_is_turn(tok[0]);
    if (out[n].turn) {
      if (secret && secret[0]) {
        uint8_t mac[20];
        char u[160];

        snprintf(u, sizeof(u), "%lld:%s", (long long)(now + (ttl ? ttl : 3600)), name && name[0] ? name : "tvh");
        whep_hmac_sha1((const uint8_t *)secret, strlen(secret), (const uint8_t *)u, strlen(u), mac);
        strlcpy(out[n].user, u, sizeof(out[n].user));
        base64_encode(out[n].cred, sizeof(out[n].cred), mac, sizeof(mac));
      } else {
        if (nt > 1)
          strlcpy(out[n].user, tok[1], sizeof(out[n].user));
        if (nt > 2)
          strlcpy(out[n].cred, tok[2], sizeof(out[n].cred));
      }
    }
    n++;
  }
  return n;
}

int
whep_ice_current(const char *name, whep_ice_server_t *out, int max)
{
  return whep_ice_parse(config.webrtc_ice_servers, config.webrtc_turn_secret, config.webrtc_turn_ttl,
                        name, time(NULL), out, max);
}

static void
whep_ice_quote(char *dst, size_t size, const char *s)
{
  size_t o = 0;

  for (; *s && o + 3 < size; s++) {
    if (*s == '"' || *s == '\\')
      dst[o++] = '\\';
    dst[o++] = *s;
  }
  dst[o] = '\0';
}

char *
whep_ice_link(const whep_ice_server_t *l, int n)
{
  char *out = NULL, tmp[1100], u[400], c[220];
  size_t len = 0;
  int i;

  for (i = 0; i < n; i++) {
    if (l[i].turn) {
      whep_ice_quote(u, sizeof(u), l[i].user);
      whep_ice_quote(c, sizeof(c), l[i].cred);
      snprintf(tmp, sizeof(tmp), "%s<%s>; rel=\"ice-server\"; username=\"%s\"; credential=\"%s\"; "
               "credential-type=\"password\"", i ? ", " : "", l[i].url, u, c);
    } else {
      snprintf(tmp, sizeof(tmp), "%s<%s>; rel=\"ice-server\"", i ? ", " : "", l[i].url);
    }
    out = realloc(out, len + strlen(tmp) + 1);
    memcpy(out + len, tmp, strlen(tmp) + 1);
    len += strlen(tmp);
  }
  return out;
}

static size_t
whep_ice_pct(char *dst, size_t size, const char *s)
{
  size_t o = 0;

  for (; *s && o + 4 < size; s++) {
    unsigned char ch = *s;

    if (isalnum(ch) || ch == '-' || ch == '_' || ch == '.' || ch == '~')
      dst[o++] = ch;
    else
      o += snprintf(dst + o, size - o, "%%%02X", ch);
  }
  dst[o] = '\0';
  return o;
}

void
whep_ice_rtc(const whep_ice_server_t *l, char *buf, size_t size)
{
  char u[400], c[200];
  const char *colon;

  if (!l->turn || l->user[0] == '\0') {
    strlcpy(buf, l->url, size);
    return;
  }
  colon = strchr(l->url, ':');
  whep_ice_pct(u, sizeof(u), l->user);
  whep_ice_pct(c, sizeof(c), l->cred);
  snprintf(buf, size, "%.*s:%s:%s@%s", (int)(colon - l->url), l->url, u, c, colon + 1);
}
