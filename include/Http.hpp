#pragma once

#include <array>
#include <cstddef>
#include <string_view>

#include "dependencies/picohttpparser.h"

#include "include/Enums.hpp"
#include "include/Structs.hpp"

namespace HttpServer::Http
{
  class HttpResponse
  {
  private:
    char *packet{};
    char *content_length{};
    char *body{};
    size_t length{};

  public:
    HttpResponse() = default;
    ~HttpResponse() = default;

    HttpResponse(char *_packet, int status, std::string_view date) noexcept;

    HttpResponse(const HttpResponse &) = default;
    HttpResponse(HttpResponse &&) = default;
    HttpResponse &operator=(const HttpResponse &) = default;
    HttpResponse &operator=(HttpResponse &&) = default;

    [[nodiscard]] char *get_body() const noexcept;

    void append_content_type(const MimeType &type) noexcept;
    void append_gzip_header() noexcept;

    void finish_header();

    [[nodiscard]] unsigned write_len(size_t payload_size);

  private:
    void append(std::string_view value) noexcept;
  };

  class Http
  {
  private:
    std::array<phr_header, 64> header{};

  public:
    Http() = default;
    ~Http() = default;

    Http(const Http &) = delete;
    Http &operator=(const Http &) = delete;

    Http(Http &&) = delete;
    Http &operator=(Http &&) = delete;

  public:
    template <MethodEnum, Compression>
    unsigned handle(const HeadState &state, const RequestHead &head, io_packet_desc *packet);

    void handle_rx(io_packet_desc *rx_desc);

  public:
    [[nodiscard]] static bool ascii_iequals(std::string_view a, std::string_view b) noexcept;

    [[nodiscard]] std::tuple<HeadState, RequestHead> parse_request_head(std::string_view input, const size_t &previous_length);
  };

} // namespace HttpServer::Http
