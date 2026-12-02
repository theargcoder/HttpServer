#include <stdexcept>

#include <openssl/ssl.h>

namespace HttpServer::Crypto
{
  class TLS
  {
  public:
    SSL_CTX *ctx;

  public:
    TLS() : ctx(SSL_CTX_new(TLS_server_method()))
    {
      if(!ctx)
        throw std::runtime_error("SSL_CTX_new failed");

      SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

      SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);

      if(SSL_CTX_use_certificate_chain_file(ctx, "/etc/httpserver/tls/fullchain.pem") != 1)
        throw std::runtime_error("Failed loading certificate");

      if(SSL_CTX_use_PrivateKey_file(ctx, "/etc/httpserver/tls/fullchain.pem", SSL_FILETYPE_PEM) != 1)
        throw std::runtime_error("Failed loading private key");

      if(SSL_CTX_check_private_key(ctx) != 1)
        throw std::runtime_error("Certificate/key mismatch");
    }

    ~TLS() noexcept
    {
      if(ctx)
      {
        SSL_CTX_free(ctx);
        ctx = nullptr;
      }
    }

    TLS(const TLS &) = delete;
    TLS(TLS &&) = delete;
    TLS &operator=(const TLS &) = delete;
    TLS &operator=(TLS &&) = delete;
  };

} // namespace HttpServer::Crypto
