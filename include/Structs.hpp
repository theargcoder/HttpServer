
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <optional>
#include <string_view>

#include "include/Enums.hpp"

namespace HttpServer
{

  struct io_packet_desc
  {
    uint64_t addr{}; // Offset into UMEM, not a userspace pointer.
    uint32_t len{};
    desc_event flags{};
    int client_fd{ -1 };

    void *socket_owner{};
  };

  struct alignas(std::hardware_destructive_interference_size) signal_t
  {
    std::atomic<uint32_t> value;
  };

  struct AuthDecision
  {
    bool accepted;
    uint64_t viewer;
    int status;
  };

  struct RequestHead
  {
    std::string_view method;
    std::string_view path;
    std::optional<std::string_view> authorization;
    bool gzip{ false };
    size_t header_bytes{ 0 };
    int minor_version{ 0 };
    bool duplicate_authorization{ false };
  };

} // namespace HttpServer
