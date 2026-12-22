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

#ifndef TICK_HTTPS_H
#define TICK_HTTPS_H

#ifdef USE_HTTP

#include <WebServer.h>

#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

// SPIFFS locations of the TLS key material. The private key must never be
// handed out by the static file server, so the HTTP layer refers to it too.
#define TLS_CERT_FILE "/cert.pem"
#define TLS_KEY_FILE "/key.pem"

// A NetworkClient that wraps an accepted TCP connection in TLS.
//
// The wrapper takes over the socket of an accepted plain client (an internal
// NetworkClient copy keeps the socket handle alive) and implements the
// Client/Stream interface on top of mbedtls_ssl_read() and mbedtls_ssl_write().
// The TLS handshake is driven lazily: available(), read(), peek() and write()
// advance it as far as the socket currently allows, so a connection that is
// still handshaking simply reports "no data" until the peer's next flight
// arrives.
class TlsClient : public NetworkClient {
public:
  TlsClient() = default;

  // Take over `accepted` and bind it to `ssl`, which must have been reset for
  // a new session by its owner.
  void attach(NetworkClient &accepted, mbedtls_ssl_context *ssl);
  // Send close-notify (best effort), release the session and close the socket.
  void detach(void);

  int fd() const override;
  size_t write(const uint8_t *buf, size_t size) override;
  int read(uint8_t *buf, size_t size) override;
  int available() override;
  int peek() override;
  void stop() override;
  uint8_t connected() override;

private:
  void pumpHandshake(void);

  NetworkClient _inner;  // keeps the accepted socket alive
  mbedtls_ssl_context *_ssl = nullptr;
  bool _handshakeDone = false;
  bool _failed = false;
  uint8_t _pushback = 0;  // one-byte pushback for peek()
  bool _hasPushback = false;
};

// A WebServer that serves the user interface over HTTPS (TLS).
//
// The certificate and the private key live as PEM files in SPIFFS
// (/cert.pem and /key.pem). On the first boot they are generated as a
// self-signed EC P-256 pair; on later boots they are loaded and reused. If
// the stored files cannot be parsed, they are regenerated.
class SecureWebServer : public WebServer {
public:
  SecureWebServer(int port = 443);

  // Load or generate the certificate material and set up the TLS server
  // context. Must be called before begin(); returns false on a fatal error,
  // in which case the server must not be started.
  bool prepare(void);

  // The TLS-wrapped client of the current request.
  NetworkClient &client() override;

protected:
  NetworkClient &acceptClient() override;
  void closeClient() override;

private:
  TlsClient _tls;
  mbedtls_ssl_config _conf;
  mbedtls_x509_crt _crt;
  mbedtls_pk_context _pk;
  mbedtls_ssl_context _sslCtx;
  bool _prepared = false;
};

#endif /* USE_HTTP */
#endif /* TICK_HTTPS_H */
