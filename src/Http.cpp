#include <atomic>
#include <chrono>
#include <cstddef>
#include <string_view>
#include <thread>
#include <tuple>

#include "include/Converters.hpp"
#include "include/Defines.hpp"
#include "include/Http.hpp"
#include "include/HttpServer.hpp"
#include "include/Socket.hpp"

namespace HttpServer::Http
{
  HttpResponse::HttpResponse(char *_packet, int status, std::string_view date) noexcept : packet(_packet)
  {
    const auto status_text = status_line(status);

    append(status_text);
    append(date);
    append("Content-Length: ");

    content_length = packet + length;
    append("          \r\n");
  }

  [[nodiscard]] char *HttpResponse::get_body() const noexcept
  {
    return body;
  }

  void HttpResponse::append_content_type(const MimeType &type) noexcept
  {
    append("Content-Type: ");
    append(MimeTypeContentTypeStr(type));
    append("\r\n");
  }

  void HttpResponse::append_gzip_header() noexcept
  {
    append("Content-Encoding: gzip\r\n");
  }

  void HttpResponse::finish_header()
  {
    append("Connection: keep-alive\r\n\r\n");
    body = packet + length;
  }

  [[nodiscard]] unsigned HttpResponse::write_len(size_t payload_size)
  {
    const auto [end, error] = std::to_chars(content_length, content_length + 8, payload_size);

    length += payload_size;

    return static_cast<unsigned>(length);
  }

  void HttpResponse::append(std::string_view value) noexcept
  {
    std::memcpy(packet + length, value.data(), value.size());
    length += value.size();
  }

  bool Http::ascii_iequals(std::string_view a, std::string_view b) noexcept
  {
    if(a.size() != b.size())
    {
      return false;
    }

    for(size_t i = 0; i < a.size(); ++i)
    {
      char a_char = a[i];
      char b_char = b[i];

      if(a_char >= 'A' && a_char <= 'Z')
      {
        a_char = static_cast<char>(a_char - 'A' + 'a');
      }
      if(b_char >= 'A' && b_char <= 'Z')
      {
        b_char = static_cast<char>(b_char - 'A' + 'a');
      }

      if(a_char != b_char)
      {
        return false;
      }
    }

    return true;
  }

  [[nodiscard]] std::tuple<HeadState, RequestHead> Http::parse_request_head(std::string_view input, const size_t &previous_length)
  {
    const char *method = nullptr;
    const char *path = nullptr;
    size_t method_len = 0;
    size_t path_len = 0;
    size_t header_count = this->header.size();
    RequestHead out{};

    const int parsed
        = phr_parse_request(input.data(), input.size(), &method, &method_len, &path, &path_len, &out.minor_version, this->header.data(), &header_count, previous_length);

    if(parsed == -2)
    {
      return std::make_tuple(HeadState::INCOMPLETE, out);
    }

    if(parsed < 0)
    {
      return std::make_tuple(HeadState::MALFORMED, out);
    }

    out.method = { method, method_len };
    out.path = { path, path_len };
    out.header_bytes = static_cast<size_t>(parsed);

    bool gzip_found = false;
    bool gzip_accepted = false;

    for(size_t i = 0; i < header_count; ++i)
    {
      if(this->header[i].name == nullptr)
      {
        return std::make_tuple(HeadState::MALFORMED, out);
      }

      const std::string_view name{ this->header[i].name, this->header[i].name_len };
      const std::string_view value{ this->header[i].value, this->header[i].value_len };

      if(ascii_iequals(name, "Authorization"))
      {
        if(out.authorization.has_value())
        {
          out.duplicate_authorization = true;
          return std::make_tuple(HeadState::MALFORMED, out);
        }

        out.authorization = value;
        continue;
      }

      if(!ascii_iequals(name, "Accept-Encoding"))
      {
        continue;
      }

      // Accept-Encoding can contain multiple comma-separated coding entries.
      size_t pos = 0;

      while(pos < value.size())
      {
        const size_t comma = value.find(',', pos);
        const size_t end = comma == std::string_view::npos ? value.size() : comma;

        std::string_view encoding = value.substr(pos, end - pos);

        // Trim HTTP optional whitespace.
        const size_t first = encoding.find_first_not_of(" \t");
        if(first != std::string_view::npos)
        {
          encoding.remove_prefix(first);

          const size_t last = encoding.find_last_not_of(" \t");
          encoding.remove_suffix(encoding.size() - last - 1);

          const size_t semicolon = encoding.find(';');
          const std::string_view token = encoding.substr(0, semicolon);

          if(ascii_iequals(token, "gzip"))
          {
            gzip_found = true;

            bool accepted = true;

            if(semicolon != std::string_view::npos)
            {
              std::string_view parameters = encoding.substr(semicolon + 1);

              // Explicit q=0 means gzip is not acceptable.
              const size_t q = parameters.find("q=");
              if(q != std::string_view::npos)
              {
                const std::string_view quality = parameters.substr(q + 2);
                accepted = !quality.empty() && quality.front() != '0';
              }
            }

            gzip_accepted = accepted;
          }
        }

        if(comma == std::string_view::npos)
        {
          break;
        }

        pos = comma + 1;
      }
    }

    out.gzip = gzip_found && gzip_accepted;

    return std::make_tuple(HeadState::COMPLETE, out);
  }

  template <>
  unsigned Http::handle<MethodEnum::GET, Compression::NONE>(const HeadState &state, const RequestHead &head, char *tx_ptr)
  {
    ErrorCode error_code = ErrorCode::Count;

    char date_buff[64];

    const auto now_sec = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    const std::time_t time_t_now = std::chrono::system_clock::to_time_t(now_sec);
    const auto date = get_http_date(time_t_now, &date_buff[0]);

    HttpResponse response(tx_ptr, 200, date);
    MimeType mime_type = MimeType::HTML;
    std::string file_name;

    if(state == HeadState::MALFORMED)
    {
      error_code = ErrorCode::InternalServerError;
      const size_t len = craft_http_error_response(tx_ptr, error_code);
      return response.write_len(len);
    }

    if(head.path == "/")
    {
      file_name = "index_en.html";
      mime_type = MimeType::HTML;
    }
    else
    {
      file_name = head.path.substr(1);
      mime_type = ExtensionToMimeType(head.path);
    }

    response.append_content_type(mime_type);
    response.finish_header();

    const auto it = HttpServer::raw_files.find(file_name);

    unsigned full_len = 0;
    if(it != HttpServer::raw_files.end())
    {
      char *body = response.get_body();
      std::memcpy(body, it->second.data(), it->second.size());
      full_len = response.write_len(it->second.size());
    }
    else
    {
      error_code = ErrorCode::InternalServerError;
      const size_t len = craft_http_error_response(tx_ptr, error_code);
      full_len = response.write_len(len);
    }

    return full_len;
  }

  template <>
  unsigned Http::handle<MethodEnum::GET, Compression::GZIP>(const HeadState &state, const RequestHead &head, char *tx_ptr)
  {
    ErrorCode error_code = ErrorCode::Count;

    char date_buff[64];

    const auto now_sec = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    const std::time_t time_t_now = std::chrono::system_clock::to_time_t(now_sec);
    const auto date = get_http_date(time_t_now, &date_buff[0]);

    HttpResponse response(tx_ptr, 200, date);
    MimeType mime_type = MimeType::HTML;
    std::string file_name;

    if(state == HeadState::MALFORMED)
    {
      error_code = ErrorCode::InternalServerError;
      const size_t len = craft_http_error_response(tx_ptr, error_code);
      return response.write_len(len);
    }

    if(head.path == "/")
    {
      file_name = "index_en.html";
      mime_type = MimeType::HTML;
    }
    else
    {
      file_name = head.path.substr(1);
      mime_type = ExtensionToMimeType(head.path);
    }

    response.append_content_type(mime_type);
    response.append_gzip_header();
    response.finish_header();

    const auto it = HttpServer::compressed_files.find(file_name);

    unsigned full_len = 0;
    if(it != HttpServer::compressed_files.end())
    {
      char *body = response.get_body();
      std::memcpy(body, it->second.data(), it->second.size());
      full_len = response.write_len(it->second.size());
    }
    else
    {
      error_code = ErrorCode::InternalServerError;
      const size_t len = craft_http_error_response(tx_ptr, error_code);
      full_len = response.write_len(len);
    }

    return full_len;
  }

  void Http::handle_rx(io_packet_desc *rx_desc)
  {
    auto *socket = reinterpret_cast<HttpServer::Socket *>(rx_desc->socket_owner);
    std::string_view rx_view(socket->get_rx_umem_ptr() + rx_desc->addr, rx_desc->len);
    io_packet_desc *tx_desc = socket->wait_for_tx_packet();
    auto *tx_ptr = socket->get_tx_umem_ptr() + tx_desc->addr;
    tx_desc->client_fd = rx_desc->client_fd;

    const auto [parsed, head] = this->parse_request_head(rx_view, 0);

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
      {
        tx_desc->len = this->handle<MethodEnum::GET, Compression::GZIP>(parsed, head, tx_ptr);
      }
      else
      {
        tx_desc->len = this->handle<MethodEnum::GET, Compression::NONE>(parsed, head, tx_ptr);
      }
      break;

    case MethodEnum::POST:
    case MethodEnum::PUT:
    case MethodEnum::DELETE:
    case MethodEnum::INVALID:
    default:
    {
      tx_desc->len = craft_http_error_response(tx_ptr, ErrorCode::UnsupportedMethod);
    }
    break;
    }

    socket->wait_for_tx_release(tx_desc);
    socket->wait_for_rx_release(rx_desc);

    HttpServer::file_user_count.value.fetch_sub(1, std::memory_order_acquire);

    //
  }

} // namespace HttpServer::Http
