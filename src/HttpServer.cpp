#include "include/HttpServer.hpp"
#include "include/Socket.hpp"
#include <thread>
#include <vector>

namespace HttpServer
{
  const char *HOST = nullptr;
  const char *HTTP_PORT = nullptr;
  const char *HTTPS_PORT = nullptr;

  signal_t running{ .value = true }; // we are runnign by default ...
  signal_t file_user_count{};

  std::vector<std::jthread> threads;
  std::vector<HttpServer::Socket> sockets;

  std::unordered_map<std::string, std::string> raw_files{};
  std::unordered_map<std::string, std::string> compressed_files{};

} // namespace HttpServer
