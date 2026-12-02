#pragma once

#include <charconv>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string_view>

#if defined(__x86_64__) || defined(_M_X64)
#include <emmintrin.h>
#endif

#include "include/Converters.hpp"
#include "include/Enums.hpp"

namespace HttpServer
{
  inline constexpr unsigned CHUNK_SIZE = 4096 * 32;
  inline constexpr unsigned RING_BUFFER_SIZE = 1 << 10;

  // Total chunks split 50/50 between RX and TX to satisfy the assertions
  inline constexpr unsigned RX_FRAME_COUNT = RING_BUFFER_SIZE;
  inline constexpr unsigned TX_FRAME_COUNT = RING_BUFFER_SIZE;

  inline constexpr unsigned RX_UMEM_LEN = CHUNK_SIZE * RX_FRAME_COUNT; // In prod it should be 2 GB UMEM pool 2^17 * 32kb
  inline constexpr unsigned TX_UMEM_LEN = CHUNK_SIZE * TX_FRAME_COUNT; // In prod it should be 2 GB UMEM pool 2^17 * 32kb
  inline constexpr uint32_t RX_GID = 0;
  inline constexpr uint32_t TX_GID = 1;

  inline constexpr unsigned HTTP_QUEUE_SIZE = RING_BUFFER_SIZE;      // so its 1:1 ratio
  inline constexpr unsigned DBREADERS_QUEUE_SIZE = RING_BUFFER_SIZE; // so its 1:1 ratio
  inline constexpr unsigned MAX_QUERY_PIPELINE_DEPTH = 128;          // plenty of juice

  static_assert(RING_BUFFER_SIZE > 0 && (RING_BUFFER_SIZE & (RING_BUFFER_SIZE - 1U)) == 0, "RING_BUFFER_SIZE must be a power of two");
  static_assert(RING_BUFFER_SIZE <= 32768, "Provided buffer rings support at most 32768 entries");
  static_assert(RX_FRAME_COUNT > 0, "RX_FRAME_COUNT must be nonzero");
  static_assert(TX_FRAME_COUNT > 0, "TX_FRAME_COUNT must be nonzero");
  static_assert(RX_FRAME_COUNT == RING_BUFFER_SIZE, "RX frame count must match descriptor ring size");
  static_assert(TX_FRAME_COUNT == RING_BUFFER_SIZE, "TX frame count must match descriptor ring size");
  static_assert(RX_FRAME_COUNT <= RING_BUFFER_SIZE, "RX_FRAME_COUNT must not exceed the provided buffer ring capacity");
  static_assert(TX_FRAME_COUNT <= RING_BUFFER_SIZE, "TX_FRAME_COUNT must not exceed the TX descriptor ring capacity");
  static_assert(RX_FRAME_COUNT <= 65536, "Provided-buffer IDs are 16-bit");

  inline static std::string_view get_http_date(std::time_t now_sec, char *buffer)
  {
    // Buffer must be at least 38 bytes: "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n\0"
    struct tm tm_gmt;
    gmtime_r(&now_sec, &tm_gmt);

    // strftime without locale overhead or manual sprint
    const unsigned len = std::strftime(buffer, 64, "Date: %a, %d %b %Y %T GMT\r\n", &tm_gmt);
    return { buffer, len };
  }

  inline static void __attribute__((always_inline)) native_yield() noexcept
  {
#if defined(__x86_64__) || defined(_M_X64)
    _mm_pause();
#elif defined(__ARM_ARCH) || defined(_M_ARM64)
    asm volatile("yield" ::: "memory");
#endif
  }

  inline static std::string_view status_line(int status) noexcept
  {
    switch(status)
    {
    case 200:
      return "HTTP/1.1 200 OK\r\n";
    case 201:
      return "HTTP/1.1 201 Created\r\n";
    case 400:
      return "HTTP/1.1 400 Bad Request\r\n";
    case 401:
      return "HTTP/1.1 401 Unauthorized\r\n";
    case 404:
      return "HTTP/1.1 404 Not Found\r\n";
    case 503:
      return "HTTP/1.1 503 Service Unavailable\r\n";
    default:
      return "HTTP/1.1 500 Internal Server Error\r\n";
    }
  };

  inline static unsigned craft_http_error_response(char *packet, const ErrorCode &error)
  {
    constexpr std::string_view HTTP_TYPE = "HTTP/1.1 ";
    constexpr std::string_view HTTP_CONTENT_TYPE = "Content-Type: application/json; charset=utf-8\r\n";
    constexpr std::string_view HTTP_CONTENT_LEN = "Content-Length: ";
    constexpr std::string_view HTTP_CONNECTION = "\r\nConnection: keep-alive\r\n\r\n";

    size_t len = 0;
    const std::string_view HTTP_ERROR_CODE = ErrorCodeHttpStatusStr(error);
    const std::string_view HTTP_ERROR_MSG = ErrorCodeErrorMessageStr(error);

    std::memcpy(&packet[len], HTTP_TYPE.data(), HTTP_TYPE.size()), len += HTTP_TYPE.size();
    std::memcpy(&packet[len], HTTP_ERROR_CODE.data(), HTTP_ERROR_CODE.size()), len += HTTP_ERROR_CODE.size();
    std::memcpy(&packet[len], HTTP_CONTENT_TYPE.data(), HTTP_CONTENT_TYPE.size()), len += HTTP_CONTENT_TYPE.size();
    std::memcpy(&packet[len], HTTP_CONTENT_LEN.data(), HTTP_CONTENT_LEN.size()), len += HTTP_CONTENT_LEN.size();

    const auto &[ptr_2, errc_2] = std::to_chars(&packet[len], &packet[len] + 10, HTTP_ERROR_MSG.size());
    len += static_cast<size_t>(ptr_2 - &packet[len]);

    std::memcpy(&packet[len], HTTP_CONNECTION.data(), HTTP_CONNECTION.size()), len += HTTP_CONNECTION.size();
    std::memcpy(&packet[len], HTTP_ERROR_MSG.data(), HTTP_ERROR_MSG.size()), len += HTTP_ERROR_MSG.size();

    return static_cast<unsigned>(len);
  }

} // namespace HttpServer
