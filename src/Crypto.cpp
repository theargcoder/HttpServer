#include <algorithm>
#include <cstring>
#include <stdexcept>

#include "include/Crypto.hpp"
#include "include/HttpServer.hpp"
#include "include/Socket.hpp"

#include <openssl/bio.h>

namespace HttpServer::Crypto
{
  BIO_METHOD *TLSConnection::get_bio_method()
  {
    static BIO_METHOD *method = []()
    {
      BIO_METHOD *m = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "io_uring_tls_bio");

      if(!m)
        throw std::runtime_error("BIO_meth_new failed");

      BIO_meth_set_create(m, bio_create);
      BIO_meth_set_destroy(m, bio_destroy);
      BIO_meth_set_read(m, bio_read);
      BIO_meth_set_write(m, bio_write);
      BIO_meth_set_ctrl(m, bio_ctrl);

      return m;
    }();

    return method;
  }

  int TLSConnection::bio_create(BIO *bio)
  {
    BIO_set_init(bio, 1);
    BIO_set_data(bio, nullptr);
    return 1;
  }

  int TLSConnection::bio_destroy(BIO *bio)
  {
    if(!bio)
      return 0;

    BIO_set_data(bio, nullptr);
    BIO_set_init(bio, 0);

    return 1;
  }

  int TLSConnection::bio_read(BIO *bio, char *out, int outl)
  {
    auto *connection = static_cast<TLSConnection *>(BIO_get_data(bio));

    BIO_clear_retry_flags(bio);

    if(connection->rx_avail == 0)
    {
      BIO_set_retry_read(bio);
      return -1;
    }

    const size_t len = std::min(static_cast<size_t>(outl), connection->rx_avail);

    std::memcpy(out, connection->rx_ptr, len);

    connection->rx_ptr += len;
    connection->rx_avail -= len;

    return static_cast<int>(len);
  }

  int TLSConnection::bio_write(BIO *bio, const char *in, int inl)
  {
    auto *connection = static_cast<TLSConnection *>(BIO_get_data(bio));

    BIO_clear_retry_flags(bio);

    const size_t space = connection->tx_capacity - connection->tx_len;

    if(space == 0)
    {
      BIO_set_retry_write(bio);
      return -1;
    }

    const size_t len = std::min(static_cast<size_t>(inl), space);

    std::memcpy(connection->tx_ptr + connection->tx_len, in, len);

    connection->tx_len += len;

    return static_cast<int>(len);
  }

  long TLSConnection::bio_ctrl(BIO *, int cmd, long, void *)
  {
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
  }

  void TLSConnection::set_rx_buffer(const char *ptr, size_t len)
  {
    rx_ptr = ptr;
    rx_avail = len;
  }

  void TLSConnection::set_tx_buffer(char *ptr, size_t capacity)
  {
    tx_ptr = ptr;
    tx_capacity = capacity;
    tx_len = 0;
  }

  TLSConnection::TLSConnection(SSL_CTX *ctx) : ssl(SSL_new(ctx))
  {
    if(!ssl)
      throw std::runtime_error("SSL_new failed");

    this->rbio = BIO_new(get_bio_method());
    this->wbio = BIO_new(get_bio_method());

    if(this->rbio == nullptr || this->wbio == nullptr)
    {
      BIO_free(this->rbio);
      BIO_free(this->wbio);
      SSL_free(this->ssl);
      throw std::runtime_error("BIO_new failed");
    }

    BIO_set_data(this->rbio, this);
    BIO_set_data(this->wbio, this);

    SSL_set_bio(this->ssl, this->rbio, this->wbio);

    SSL_set_accept_state(this->ssl);
  }

  TLSConnection::~TLSConnection()
  {
    SSL_free(ssl);
  }

  TLSConnection::TLSConnection(TLSConnection &&other) noexcept : ssl(other.ssl), rbio(other.rbio), wbio(other.wbio)
  {
    other.ssl = nullptr;
    other.rbio = nullptr;
    other.wbio = nullptr;
    if(this->rbio != nullptr)
      BIO_set_data(this->rbio, this);
    if(this->wbio != nullptr)
      BIO_set_data(this->wbio, this);
  }

  // Move assignment
  TLSConnection &TLSConnection::operator=(TLSConnection &&other) noexcept
  {
    if(this != &other)
    {
      SSL_free(ssl); // Clean up current resources

      ssl = other.ssl;
      rbio = other.rbio;
      wbio = other.wbio;

      other.ssl = nullptr;
      other.rbio = nullptr;
      other.wbio = nullptr;

      if(this->rbio != nullptr)
        BIO_set_data(this->rbio, this);
      if(this->wbio != nullptr)
        BIO_set_data(this->wbio, this);
    }
    return *this;
  }

  TLS::TLS() : ctx(SSL_CTX_new(TLS_server_method()))
  {
    if(!ctx)
      throw std::runtime_error("SSL_CTX_new failed");

    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);

    if(SSL_CTX_use_certificate_chain_file(ctx, "/etc/httpserver/tls/fullchain.pem") != 1)
      throw std::runtime_error("Failed loading certificate");

    if(SSL_CTX_use_PrivateKey_file(ctx, "/etc/httpserver/tls/privkey.pem", SSL_FILETYPE_PEM) != 1)
      throw std::runtime_error("Failed loading private key");

    if(SSL_CTX_check_private_key(ctx) != 1)
      throw std::runtime_error("Certificate/key mismatch");
  }

  TLS::~TLS() noexcept
  {
    if(ctx)
    {
      SSL_CTX_free(ctx);
      ctx = nullptr;
    }
  }

  void TLS::add_connection(uint32_t fd)
  {
    fd_to_connection.insert_or_assign(fd, TLSConnection{ ctx });
  }

  decltype(TLS::fd_to_connection)::iterator TLS::find_connection(uint32_t fd)
  {
    return fd_to_connection.find(fd);
  }

  void TLS::close_connection(uint32_t fd) noexcept
  {
    auto it = this->fd_to_connection.find(fd);

    if(it == this->fd_to_connection.end())
      return;

    this->fd_to_connection.erase(it);
  }

  void TLS::handle_rx(Http::Http *http, decltype(TLS::fd_to_connection)::iterator it, HttpServer::io_packet_desc *rx_desc)
  {
    char decrypt_buff[HttpServer::CHUNK_SIZE + 4096];
    char response_buff[HttpServer::CHUNK_SIZE + 4096];

    auto &connection = it->second;

    // 2. Acquire the TX buffer.
    auto *socket = reinterpret_cast<HttpServer::Socket *>(rx_desc->socket_owner);
    io_packet_desc *tx_desc = socket->wait_for_tx_packet();
    tx_desc->client_fd = rx_desc->client_fd;
    auto *tx_ptr = reinterpret_cast<char *>(socket->get_tx_umem_ptr() + tx_desc->addr);

    // 3. RX buffer
    auto *rx_ptr = reinterpret_cast<char *>(socket->get_rx_umem_ptr() + rx_desc->addr);

    // 4. Attach the current RX and TX buffers to the BIO callbacks.
    connection.set_rx_buffer(rx_ptr, rx_desc->len);
    connection.set_tx_buffer(tx_ptr, HttpServer::CHUNK_SIZE);

    // 5. Complete TLS handshake.
    if(!connection.handshake_completed)
    {
      int ret = SSL_do_handshake(connection.ssl);

      if(ret == 1)
      {
        connection.handshake_completed = true;
      }
      else
      {
        int error = SSL_get_error(connection.ssl, ret);

        if(error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
        {
          // Fatal TLS handshake error.
          return;
        }
      }
    }

    // 6. Decrypt application data.
    if(connection.handshake_completed)
    {
      size_t decrypted_len = 0;
      size_t response_len = 0;

      int ret = SSL_read_ex(connection.ssl, &decrypt_buff[0], sizeof(decrypt_buff), &decrypted_len);

      if(ret == 1)
      {
        std::string_view view(&decrypt_buff[0], decrypted_len);

        const auto [parsed, head] = http->parse_request_head(view, 0);

        if(parsed == HeadState::INCOMPLETE)
        {
          socket->close_connection(rx_desc->client_fd);
          socket->wait_for_rx_release(rx_desc);
          return;
        }

        const auto meth_enum = toMethodEnum(head.method);

        for(;;)
        {
          uint32_t expected = HttpServer::file_user_count.value.load(std::memory_order_acquire);
          for(; (expected & FILES_MAP_BLOCKED) > 0;)
          {
            std::this_thread::sleep_for(std::chrono::milliseconds{ 1 }); // reloading files will take a while thanks to I/O ...
            expected = HttpServer::file_user_count.value.load(std::memory_order_acquire);
          }

          if(HttpServer::file_user_count.value.compare_exchange_strong(expected, expected + 1, std::memory_order_acquire, std::memory_order_relaxed))
          {
            break;
          }
        }

        switch(meth_enum)
        {
        case MethodEnum::GET:
          if(head.gzip)
            response_len = http->handle<MethodEnum::GET, Compression::GZIP>(parsed, head, &response_buff[0]);
          else
            response_len = http->handle<MethodEnum::GET, Compression::NONE>(parsed, head, &response_buff[0]);
          break;

        case MethodEnum::POST:
        case MethodEnum::PUT:
        case MethodEnum::DELETE:
        case MethodEnum::INVALID:
        default:
          response_len = craft_http_error_response(&response_buff[0], ErrorCode::UnsupportedMethod);
          break;
        }

        HttpServer::file_user_count.value.fetch_sub(1, std::memory_order_acquire);

        // 8. Encrypt the HTTP response directly into TX UMEM.
        size_t written = 0;

        ret = SSL_write_ex(connection.ssl, &response_buff[0], response_len, &written);

        if(ret != 1)
        {
          int error = SSL_get_error(connection.ssl, ret);

          if(error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
          {
            // Fatal TLS write error.
            return;
          }
        }
      }
      else
      {
        const int error = SSL_get_error(connection.ssl, ret);

        if(error == SSL_ERROR_ZERO_RETURN)
        {
          // Peer sent TLS close_notify.
          return;
        }

        if(error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
        {
          // Fatal TLS read error.
          return;
        }
      }
    }

    // 9. Submit encrypted output directly from TX UMEM.
    tx_desc->len = connection.tx_len;

    socket->wait_for_tx_release(tx_desc);
    socket->wait_for_rx_release(rx_desc);
  }

} // namespace HttpServer::Crypto
