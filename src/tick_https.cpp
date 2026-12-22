// Copyright (C) 2024, 2025 Jakub "lenwe" Kramarz
// This file is part of The Tick.
//
// The Tick is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The Tick is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License

#ifdef USE_HTTP

#include "tick_https.h"

#include <Arduino.h>
#include <SPIFFS.h>
#ifdef USE_WIFI
#include <WiFi.h>
#endif

#include <errno.h>
#include <limits.h>
#include <lwip/sockets.h>

#include <esp_random.h>

#include <mbedtls/asn1.h>
#include <mbedtls/md.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/oid.h>
#include <psa/crypto.h>

#include "tick_default_config.h"
#include "tick_utils.h"

// Fixed validity window of the generated certificate. The device clock may be
// unset on the first boot (there is no NTP), so absolute dates are used.
#define TLS_CERT_NOT_BEFORE "20240101000000"
#define TLS_CERT_NOT_AFTER "20391231235959"

// ---------------------------------------------------------------------------
// TLS BIO callbacks over the accepted socket
// ---------------------------------------------------------------------------

static int tlsBioSend(void *p, const unsigned char *buf, size_t len) {
  TlsClient *self = static_cast<TlsClient *>(p);
  const int fd = self->fd();
  if (fd < 0) {
    return MBEDTLS_ERR_NET_CONN_RESET;
  }
  const int n = send(fd, buf, len, MSG_DONTWAIT);
  if (n > 0) {
    return n;
  }
  if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
    return MBEDTLS_ERR_SSL_WANT_WRITE;
  }
  return MBEDTLS_ERR_NET_CONN_RESET;
}

static int tlsBioRecv(void *p, unsigned char *buf, size_t len) {
  TlsClient *self = static_cast<TlsClient *>(p);
  const int fd = self->fd();
  if (fd < 0) {
    return 0;  // the connection is gone
  }
  const int n = recv(fd, buf, len, MSG_DONTWAIT);
  if (n > 0) {
    return n;
  }
  if (n == 0) {
    return 0;  // orderly shutdown by the peer
  }
  if (errno == EAGAIN || errno == EWOULDBLOCK) {
    return MBEDTLS_ERR_SSL_WANT_READ;
  }
  return MBEDTLS_ERR_NET_CONN_RESET;
}

// ---------------------------------------------------------------------------
// TlsClient
// ---------------------------------------------------------------------------

void TlsClient::attach(NetworkClient &accepted, mbedtls_ssl_context *ssl) {
  _inner = accepted;  // take over the socket handle (and the unused rx buffer)
  _ssl = ssl;
  _handshakeDone = false;
  _failed = false;
  _hasPushback = false;
  if (_ssl != nullptr) {
    mbedtls_ssl_set_bio(_ssl, this, tlsBioSend, tlsBioRecv, nullptr);
  }
}

void TlsClient::detach(void) {
  if (_ssl != nullptr && _handshakeDone && !_failed) {
    mbedtls_ssl_close_notify(_ssl);  // best effort; the link may already be gone
  }
  _ssl = nullptr;
  _handshakeDone = false;
  _failed = false;
  _hasPushback = false;
  _inner.stop();
}

int TlsClient::fd() const {
  return _inner.fd();
}

void TlsClient::pumpHandshake(void) {
  if (_failed || _ssl == nullptr || _handshakeDone) {
    return;
  }
  const int ret = mbedtls_ssl_handshake(_ssl);
  if (ret == 0) {
    _handshakeDone = true;
  } else if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
    log_e("TLS handshake failed: -0x%04x", -ret);
    _failed = true;
  }
  // WANT_READ / WANT_WRITE: more of the peer's flight is needed; pump again
  // on the next available()/read()/write() call.
}

int TlsClient::available(void) {
  if (_failed || _inner.fd() < 0) {
    return 0;
  }
  pumpHandshake();
  if (_failed) {
    return 0;
  }
  if (_handshakeDone) {
    const size_t buffered = mbedtls_ssl_get_bytes_avail(_ssl);
    if (buffered > 0) {
      return buffered > (size_t)INT_MAX ? INT_MAX : (int)buffered;
    }
  }
  // No decrypted data yet: report the ciphertext waiting in the socket, so
  // that the server keeps polling (read() drives the handshake/decryption).
  int pending = 0;
  if (lwip_ioctl(_inner.fd(), FIONREAD, &pending) < 0 || pending < 0) {
    pending = 0;
  }
  return pending;
}

int TlsClient::peek(void) {
  if (_failed || _inner.fd() < 0) {
    return -1;
  }
  pumpHandshake();
  if (_failed || !_handshakeDone) {
    return -1;
  }
  if (_hasPushback) {
    return _pushback;
  }
  uint8_t b = 0;
  const int ret = mbedtls_ssl_read(_ssl, &b, 1);
  if (ret == 1) {
    _pushback = b;
    _hasPushback = true;
    return b;
  }
  if (ret == 0 || ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
    _failed = true;
  }
  return -1;
}

int TlsClient::read(uint8_t *buf, size_t size) {
  if (buf == nullptr) {
    return -1;
  }
  if (size == 0) {
    return 0;
  }
  if (_failed || _inner.fd() < 0) {
    return -1;
  }
  pumpHandshake();
  if (_failed) {
    return -1;
  }
  if (!_handshakeDone) {
    return 0;  // handshake still in progress; no plaintext yet
  }

  size_t got = 0;
  if (_hasPushback) {
    buf[0] = _pushback;
    _hasPushback = false;
    got = 1;
    if (got == size) {
      return 1;
    }
    buf += 1;
    size -= 1;
  }
  while (got < size) {
    const int ret = mbedtls_ssl_read(_ssl, buf + got, size - got);
    if (ret > 0) {
      got += (size_t)ret;
      continue;
    }
    if (ret == 0 || ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
      _failed = true;  // peer closed the session
      break;
    }
    if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
      break;  // nothing more to hand over right now
    }
    log_e("TLS read failed: -0x%04x", -ret);
    _failed = true;
    break;
  }
  if (got > 0) {
    return (int)got;
  }
  return _failed ? -1 : 0;
}

size_t TlsClient::write(const uint8_t *buf, size_t size) {
  if (buf == nullptr || size == 0) {
    return 0;
  }
  if (_failed || _inner.fd() < 0) {
    return 0;
  }
  pumpHandshake();
  if (_failed || !_handshakeDone) {
    return 0;
  }

  size_t total = 0;
  const unsigned long start = millis();
  while (total < size) {
    const int ret = mbedtls_ssl_write(_ssl, buf + total, size - total);
    if (ret > 0) {
      total += (size_t)ret;
      continue;
    }
    if (ret == MBEDTLS_ERR_SSL_WANT_WRITE || ret == MBEDTLS_ERR_SSL_WANT_READ) {
      if (millis() - start > HTTP_MAX_SEND_WAIT) {
        log_w("TLS write timed out after %u of %u bytes", (unsigned)total, (unsigned)size);
        _failed = true;
        break;
      }
      // Wait for the socket to become ready, then retry.
      fd_set set;
      FD_ZERO(&set);
      FD_SET(_inner.fd(), &set);
      struct timeval tv;
      tv.tv_sec = 0;
      tv.tv_usec = 100000;
      fd_set *rin = (ret == MBEDTLS_ERR_SSL_WANT_READ) ? &set : nullptr;
      fd_set *wout = (ret == MBEDTLS_ERR_SSL_WANT_WRITE) ? &set : nullptr;
      if (select(_inner.fd() + 1, rin, wout, nullptr, &tv) < 0) {
        log_e("TLS write select failed: errno %d", errno);
        _failed = true;
        break;
      }
      continue;
    }
    log_e("TLS write failed: -0x%04x", -ret);
    _failed = true;
    break;
  }
  return total;
}

void TlsClient::stop(void) {
  detach();
}

uint8_t TlsClient::connected(void) {
  if (_failed || _inner.fd() < 0) {
    return 0;
  }
  if (!_handshakeDone) {
    return 1;  // TCP is up, handshake in progress
  }
  return _inner.connected() ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Certificate material: load from SPIFFS or generate on first boot
// ---------------------------------------------------------------------------

static bool tlsReadWholeFile(const char *path, String &out) {
  File file = SPIFFS.open(path, "r");
  if (!file) {
    return false;
  }
  const size_t size = file.size();
  String data;
  size_t done = 0;
  if (size > 0) {
    data.reserve(size);
    char chunk[128];
    while (done < size) {
      size_t want = sizeof(chunk);
      if (want > size - done) {
        want = size - done;
      }
      const size_t got = file.readBytes(chunk, want);
      if (got == 0) {
        break;
      }
      data.concat(chunk, (unsigned int)got);
      done += got;
    }
  }
  file.close();
  if (done != size || size == 0) {
    return false;
  }
  out = data;
  return true;
}

static bool tlsWriteWholeFile(const char *path, const char *data, size_t len) {
  File file = SPIFFS.open(path, "w");
  if (!file) {
    return false;
  }
  const size_t written = file.write((const uint8_t *)data, len);
  file.close();
  return written == len;
}

static bool tlsGenerateMaterial(mbedtls_x509_crt *crt, mbedtls_pk_context *pk) {
  // -- P-256 key pair, generated through PSA and copied into a PK context
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&attributes, 256);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT);
  psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA_ANY);

  mbedtls_svc_key_id_t keyId;
  psa_status_t status = psa_generate_key(&attributes, &keyId);
  if (status != PSA_SUCCESS) {
    log_e("ECC key generation failed (%d)", (int)status);
    return false;
  }
  if (mbedtls_pk_copy_from_psa(keyId, pk) != 0) {
    log_e("Failed to copy the generated key into the PK context");
    psa_destroy_key(keyId);
    return false;
  }
  psa_destroy_key(keyId);

  // -- self-signed certificate
#ifdef USE_MDNS_RESPONDER
  const String hostName = String(mDNShost);
#else
  const String hostName = String(MDNSHOST);
#endif

  mbedtls_x509write_cert wCtx;
  mbedtls_x509write_crt_init(&wCtx);
  bool ok = false;

  unsigned char serial[8];
  for (size_t i = 0; i < sizeof(serial); i++) {
    serial[i] = esp_random() & 0xFF;
  }
  serial[0] |= 0x80;  // keep the serial non-zero and positive

  const String dn = "O=TheTick,CN=" + hostName;
  const String dnsName = hostName + ".local";

  do {
    mbedtls_x509write_crt_set_version(&wCtx, MBEDTLS_X509_CRT_VERSION_3);
    if (mbedtls_x509write_crt_set_serial_raw(&wCtx, serial, sizeof(serial)) != 0) {
      break;
    }
    if (mbedtls_x509write_crt_set_validity(&wCtx, TLS_CERT_NOT_BEFORE, TLS_CERT_NOT_AFTER) != 0) {
      break;
    }
    if (mbedtls_x509write_crt_set_subject_name(&wCtx, dn.c_str()) != 0) {
      break;
    }
    if (mbedtls_x509write_crt_set_issuer_name(&wCtx, dn.c_str()) != 0) {
      break;  // self-signed: issuer == subject
    }
    mbedtls_x509write_crt_set_subject_key(&wCtx, pk);
    mbedtls_x509write_crt_set_issuer_key(&wCtx, pk);
    mbedtls_x509write_crt_set_md_alg(&wCtx, MBEDTLS_MD_SHA256);
    if (mbedtls_x509write_crt_set_basic_constraints(&wCtx, 0, -1) != 0) {
      break;
    }
    if (mbedtls_x509write_crt_set_key_usage(&wCtx, MBEDTLS_X509_KU_DIGITAL_SIGNATURE) != 0) {
      break;
    }

    const mbedtls_asn1_buf serverAuth = {
        MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH), MBEDTLS_ASN1_OID,
        (unsigned char *)MBEDTLS_OID_SERVER_AUTH};
    const mbedtls_asn1_sequence eku = {serverAuth, nullptr};
    if (mbedtls_x509write_crt_set_ext_key_usage(&wCtx, &eku) != 0) {
      break;
    }

#if defined(PSA_WANT_ALG_SHA_1)
    if (mbedtls_x509write_crt_set_subject_key_identifier(&wCtx) != 0) {
      break;
    }
#endif

    // Subject alternative names: the mDNS name and the current interface
    // address (the device may be a station or a hotspot at generation time).
    mbedtls_x509_san_list *sanHead = nullptr;
    mbedtls_x509_san_list **sanTail = &sanHead;
    auto addSan = [&sanTail](int type, const unsigned char *data, size_t len) {
      mbedtls_x509_san_list *node = (mbedtls_x509_san_list *)calloc(1, sizeof(*node));
      if (node == nullptr) {
        return;
      }
      node->node.type = type;
      node->node.san.unstructured_name.len = len;
      node->node.san.unstructured_name.tag = 0;
      node->node.san.unstructured_name.p = (unsigned char *)data;
      *sanTail = node;
      sanTail = &node->next;
    };

    addSan(MBEDTLS_X509_SAN_DNS_NAME, (const unsigned char *)hostName.c_str(), hostName.length());
    addSan(MBEDTLS_X509_SAN_DNS_NAME, (const unsigned char *)dnsName.c_str(), dnsName.length());
#ifdef USE_WIFI
    // The address must stay alive until the SAN list is consumed below.
    IPAddress ifaceIp;
    bool haveIfaceIp = false;
    if (WiFi.getMode() == WIFI_AP) {
      ifaceIp = WiFi.softAPIP();
      haveIfaceIp = true;
    } else if (WiFi.getMode() == WIFI_STA && WiFi.status() == WL_CONNECTED) {
      ifaceIp = WiFi.localIP();
      haveIfaceIp = true;
    }
    if (haveIfaceIp) {
      addSan(MBEDTLS_X509_SAN_IP_ADDRESS, (const unsigned char *)&ifaceIp[0], 4);
    }
#endif

    const int sanRet = mbedtls_x509write_crt_set_subject_alternative_name(&wCtx, sanHead);
    while (sanHead != nullptr) {
      mbedtls_x509_san_list *next = sanHead->next;
      free(sanHead);
      sanHead = next;
    }
    if (sanRet != 0) {
      log_e("SAN extension failed: -0x%04x", -sanRet);
      break;
    }

    unsigned char *pemBuf = (unsigned char *)malloc(2048);
    if (pemBuf == nullptr) {
      break;
    }
    if (mbedtls_x509write_crt_pem(&wCtx, pemBuf, 2048) == 0) {
      ok = tlsWriteWholeFile(TLS_CERT_FILE, (const char *)pemBuf, strlen((const char *)pemBuf));
    } else {
      log_e("Certificate PEM encoding failed");
    }
    free(pemBuf);
  } while (false);

  mbedtls_x509write_crt_free(&wCtx);
  if (!ok) {
    log_e("Certificate generation failed");
    return false;
  }

  // -- private key PEM
  unsigned char keyBuf[512];
  if (mbedtls_pk_write_key_pem(pk, keyBuf, sizeof(keyBuf)) != 0) {
    log_e("Private key PEM encoding failed");
    return false;
  }
  if (!tlsWriteWholeFile(TLS_KEY_FILE, (const char *)keyBuf, strlen((const char *)keyBuf))) {
    log_e("Private key write failed");
    return false;
  }

  DBG_OUTPUT_PORT.println(F("Generated a new self-signed TLS certificate (EC P-256)"));
  return true;
}

static bool tlsLoadOrGenerateMaterial(mbedtls_x509_crt *crt, mbedtls_pk_context *pk) {
  String certPem;
  String keyPem;
  if (tlsReadWholeFile(TLS_CERT_FILE, certPem) && tlsReadWholeFile(TLS_KEY_FILE, keyPem)) {
    if (mbedtls_pk_parse_key(pk, (const unsigned char *)keyPem.c_str(), keyPem.length() + 1, nullptr, 0) == 0 &&
        mbedtls_x509_crt_parse(crt, (const unsigned char *)certPem.c_str(), certPem.length() + 1) == 0) {
      DBG_OUTPUT_PORT.println(F("Loaded the TLS certificate from SPIFFS"));
      return true;
    }
    log_w("The stored TLS certificate is invalid, regenerating it");
    SPIFFS.remove(TLS_CERT_FILE);
    SPIFFS.remove(TLS_KEY_FILE);
    mbedtls_pk_free(pk);
    mbedtls_x509_crt_free(crt);
    mbedtls_pk_init(pk);
    mbedtls_x509_crt_init(crt);
  }
  return tlsGenerateMaterial(crt, pk);
}

// ---------------------------------------------------------------------------
// SecureWebServer
// ---------------------------------------------------------------------------

SecureWebServer::SecureWebServer(int port) : WebServer(port) {
  mbedtls_ssl_config_init(&_conf);
  mbedtls_x509_crt_init(&_crt);
  mbedtls_pk_init(&_pk);
  mbedtls_ssl_init(&_sslCtx);
}

bool SecureWebServer::prepare(void) {
  if (_prepared) {
    return true;
  }
  if (psa_crypto_init() != PSA_SUCCESS) {
    log_e("psa_crypto_init failed");
    return false;
  }
  if (!tlsLoadOrGenerateMaterial(&_crt, &_pk)) {
    return false;
  }
  if (mbedtls_ssl_config_defaults(&_conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                  MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
    log_e("TLS server configuration failed");
    return false;
  }
  mbedtls_ssl_conf_authmode(&_conf, MBEDTLS_SSL_VERIFY_NONE);  // no client certificates
  if (mbedtls_ssl_conf_own_cert(&_conf, &_crt, &_pk) != 0) {
    log_e("TLS own-certificate setup failed");
    return false;
  }
  if (mbedtls_ssl_setup(&_sslCtx, &_conf) != 0) {
    log_e("TLS server context setup failed (out of memory?)");
    return false;
  }
  _prepared = true;
  return true;
}

NetworkClient &SecureWebServer::acceptClient(void) {
  NetworkClient accepted = _server.accept();
  if (!_prepared || accepted.fd() < 0) {
    _tls.detach();
    return _tls;  // disconnected client, as the base class would return
  }
  if (mbedtls_ssl_session_reset(&_sslCtx) != 0) {
    log_e("TLS session reset failed");
    accepted.stop();
    _tls.detach();
    return _tls;
  }
  _tls.attach(accepted, &_sslCtx);
  return _tls;
}

NetworkClient &SecureWebServer::client(void) {
  return _tls;
}

void SecureWebServer::closeClient(void) {
  WebServer::closeClient();
  _tls.detach();
}

#endif /* USE_HTTP */
