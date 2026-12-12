# TLS (HTTPS / HTSPS)

Tvheadend can serve its HTTP server (web interface, API, streaming, recording
downloads, ...) and HTSP over TLS using OpenSSL. TLS is off by default; the
plain HTTP and HTSP ports keep working unless you ask otherwise.

## Setup

1. Put a PEM certificate (server certificate first, intermediates after it)
   and its PEM private key somewhere readable by the user Tvheadend runs as.
2. Enable the TLS ports, either in *Configuration -> General -> Base* (group
   *TLS*) or on the command line:

        tvheadend --https_port 9443 --htsps_port 9444 \
                  --tls_cert /etc/ssl/tvh/fullchain.pem \
                  --tls_key  /etc/ssl/tvh/privkey.pem

   The command line overrides the configuration. If the key is in the same file
   as the certificate, `--tls_key` can be left out.
3. Optionally set *TLS only* (`--tls_only`) to not open the plain HTTP/HTSP
   ports at all.

In TLS only mode the plain ports are not announced either: Avahi/Bonjour
announce the web interface as `_https._tcp` with the TLS port, the HDHomeRun
emulation hands out `https://` URLs, HTSP is not announced (there is no TLS
service type) and the SAT>IP server is not started (SAT>IP clients need the
plain HTTP port for the device description and playlists).

Changing the port numbers needs a restart. A TLS port is only opened when a
certificate could be loaded at start-up.

The TLS ports serve the same content as the plain ones; HTTP over TLS
negotiates ALPN `http/1.1`, HTSP over TLS uses no ALPN. Clients need to be
configured for HTSP over TLS explicitly.

## Settings

| Setting | Option | Description |
|---------|--------|-------------|
| TLS certificate file | `--tls_cert` | PEM certificate, chain supported |
| TLS private key file | `--tls_key` | PEM key (default: certificate file) |
| HTTPS port | `--https_port` | 0 = disabled |
| HTSP over TLS port | `--htsps_port` | 0 = disabled |
| TLS only | `--tls_only` | do not open plain HTTP/HTSP ports |
| Send HSTS header | - | `Strict-Transport-Security` on HTTPS responses (off by default) |

The GUI also shows the subject, issuer, expiry date and subject alternative
names of the loaded certificate, and a warning when it expires in less than 14
days (the same warning is logged).

## Certificate renewal

The certificate and key files are checked (change time and size) when
new connections arrive, at most once per second, and again whenever the
configuration is saved; saving the configuration does not reload anything
when neither the configured paths nor the files changed. A changed pair is loaded without a restart and used by
all new connections; existing connections continue with the old certificate.
If the new files cannot be loaded (for example while a renewal is half way
written), the previous certificate stays in service and an error is logged.
This works with Let's Encrypt (`certbot renew`) without a deploy hook.

The certificate is first loaded at start-up, before privileges are dropped
(so a root-only key works for the first load). Renewal happens later, as the
Tvheadend user: the files must stay readable by that user, otherwise the
reload fails, the previous certificate stays in use and the certificate status
in the GUI shows a warning (the error is logged on every changed file state).

## Protocol and ciphers

TLS 1.2 and newer (1.3 preferred), OpenSSL default cipher list, no
compression, no renegotiation, session tickets enabled.

## Kernel TLS and sendfile

Recording downloads (`/dvrfile`) use `sendfile()`. For TLS connections
Tvheadend asks OpenSSL for kernel TLS (kTLS). If the kernel `tls` module is
loaded, OpenSSL was built with kTLS and the negotiated cipher is supported
(AES-GCM, ChaCha20-Poly1305), the file is encrypted by the kernel directly from
the page cache with `SSL_sendfile()`. Otherwise Tvheadend transparently falls
back to `read()` plus `SSL_write()`. The first connection of each kind logs
which path is used. Set the environment variable `TVH_TLS_NO_KTLS` to disable
kTLS. Active kTLS sessions show up in `/proc/net/tls_stat`.

## Limitations

* One certificate for all TLS listeners; no SNI based selection.
* HTTP profiles that pass the stream to an external program on the socket
  (pass-through with a spawned command) cannot be used over TLS.
* SAT>IP / RTSP is not available over TLS.
