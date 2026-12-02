#pragma once

#include <unordered_map>

#include <openssl/ssl.h>

#include "include/Defines.hpp"
#include "include/Http.hpp"

namespace HttpServer::Crypto
{
  struct TLSConnection
  {
    friend class TLS;

  protected:
    SSL *ssl = nullptr;
    BIO *rbio = nullptr;
    BIO *wbio = nullptr;

    const char *rx_ptr = nullptr;
    size_t rx_avail = 0;

    char *tx_ptr = nullptr;
    size_t tx_capacity = 0;
    size_t tx_len = 0;

    bool handshake_completed = false;

  private:
    static BIO_METHOD *get_bio_method();

    static int bio_create(BIO *bio);
    static int bio_destroy(BIO *bio);
    static int bio_read(BIO *bio, char *out, int outl);
    static int bio_write(BIO *bio, const char *in, int inl);
    static long bio_ctrl(BIO *bio, int cmd, long num, void *ptr);

  public:
    explicit TLSConnection(SSL_CTX *ctx);
    ~TLSConnection();

    TLSConnection(const TLSConnection &) = delete;
    TLSConnection &operator=(const TLSConnection &) = delete;
    TLSConnection(TLSConnection &&other) noexcept;
    TLSConnection &operator=(TLSConnection &&other) noexcept;

    void set_rx_buffer(const char *ptr, size_t len);
    void set_tx_buffer(char *ptr, size_t capacity);

    // clang-format off
    [[nodiscard]] SSL *get_ssl() const noexcept { return ssl; }
    [[nodiscard]] size_t get_tx_length() const noexcept { return tx_len; }
    [[nodiscard]] bool is_handshake_completed() const noexcept { return handshake_completed; }
    // clang-format on
  };

  class TLS
  {
  public:
    SSL_CTX *ctx;

  public:
    std::unordered_map<uint32_t, TLSConnection> fd_to_connection;

  public:
    TLS();
    ~TLS() noexcept;

    TLS(const TLS &) = delete;
    TLS(TLS &&) noexcept = delete;
    TLS &operator=(const TLS &) = delete;
    TLS &operator=(TLS &&) noexcept = delete;

  public:
    // clang-format off
    decltype(fd_to_connection)::iterator connection_end() noexcept { return this->fd_to_connection.end(); };
    // clang-format on
    void add_connection(uint32_t fd);
    decltype(fd_to_connection)::iterator find_connection(uint32_t fd);
    void close_connection(uint32_t fd) noexcept;

    void handle_rx(Http::Http *http, decltype(fd_to_connection)::iterator it, HttpServer::io_packet_desc *rx_desc);
  };

} // namespace HttpServer::Crypto
