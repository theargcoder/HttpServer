#pragma once

#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "include/Http.hpp"
#include "include/Socket.hpp"

namespace HttpServer
{
  constexpr uint32_t FILES_MAP_BLOCKED = 1U << 31;

  extern const char *HOST;
  extern const char *HTTP_PORT;
  extern const char *HTTPS_PORT;

  extern signal_t running;
  extern signal_t file_user_count;

  extern std::vector<std::jthread> threads;
  extern std::vector<HttpServer::Socket> sockets;

  extern std::unordered_map<std::string, std::string> raw_files;
  extern std::unordered_map<std::string, std::string> compressed_files;

} // namespace HttpServer
