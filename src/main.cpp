#include <csignal>
#include <filesystem>
#include <fstream>
#include <print>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>

#include <libdeflate.h>

#include "include/HttpServer.hpp"
#include "include/Socket.hpp"

namespace
{

  int get_actual_vcpu_count()
  {
    cpu_set_t cs;
    CPU_ZERO(&cs);

    // Get the affinity mask of the current process (respects cgroups/docker)
    if(sched_getaffinity(0, sizeof(cs), &cs) == 0)
    {
      int count = CPU_COUNT(&cs);
      if(count > 0)
        return count;
    }

    // Fallback to configured processors if affinity fails
    long nproc = sysconf(_SC_NPROCESSORS_ONLN);
    if(nproc > 0)
      return static_cast<int>(nproc);

    return 1; // Safe baseline fallback
  }

  void init_http_files()
  {
    std::println(stderr, "[startup] loading all http files (in /srv/http/ )");

    HttpServer::raw_files.clear();
    HttpServer::compressed_files.clear();

    using compress_t = std::unique_ptr<libdeflate_compressor, decltype(&libdeflate_free_compressor)>;
    compress_t compressor{ libdeflate_alloc_compressor(12), libdeflate_free_compressor };

    bool is_first = true;
    std::string files_loaded;

    std::filesystem::path dir("/srv/http/");
    std::error_code ec;
    for(const auto &it : std::filesystem::directory_iterator(dir, ec))
    {
      if(!it.is_regular_file())
      {
        continue;
      }

      if(is_first)
      {
        is_first = false;
      }
      else
      {
        files_loaded += ", ";
      }

      const auto size = it.file_size();
      std::ifstream file(it.path(), std::ios::binary);
      std::string file_str(size, '\0');
      if(!file.read(file_str.data(), static_cast<std::streamsize>(size)))
      {
        throw std::runtime_error("Failed to read file: " + std::string{ it.path() });
      }

      const std::string file_name{ it.path().filename() };
      HttpServer::raw_files[file_name] = std::move(file_str);

      const size_t max_compressed_size = libdeflate_gzip_compress_bound(compressor.get(), HttpServer::raw_files[file_name].size());

      std::string compressed(max_compressed_size, '\0');

      const size_t compressed_size
          = libdeflate_gzip_compress(compressor.get(), HttpServer::raw_files[file_name].data(), HttpServer::raw_files[file_name].size(), compressed.data(), compressed.size());

      if(compressed_size == 0)
      {
        throw std::runtime_error("Failed to gzip compress file: " + std::string{ it.path() });
      }

      compressed.resize(compressed_size);

      files_loaded += file_name;

      HttpServer::compressed_files[file_name] = std::move(compressed);
    }

    std::println(stderr, "[startup] files loaded : [{}]", files_loaded);
  }

  bool signal_handler(int signal)
  {
    if(signal == SIGTERM || signal == SIGINT)
    {
      std::print("[admin] - Received stop signal ({}), shutting down gracefully...\n", signal);

      HttpServer::running.value.store(false, std::memory_order_seq_cst);

      return true;
    }
    else if(signal == SIGUSR1 || signal == SIGUSR2)
    {
      std::print("[admin] - Received SIGUSR1/2 - reload http files from /srv/http/ starting load ...\n");

      for(;;)
      {
        uint32_t expected;
        for(;;)
        {
          expected = HttpServer::file_user_count.value.load(std::memory_order_acquire);
          if(HttpServer::file_user_count.value.compare_exchange_strong(expected, expected | HttpServer::FILES_MAP_BLOCKED, std::memory_order_acquire, std::memory_order_relaxed))
            break;
          HttpServer::native_yield();
        }

        for(; expected != HttpServer::FILES_MAP_BLOCKED;) // wait on the threads that are still sending
        {
          HttpServer::native_yield();
          expected = HttpServer::file_user_count.value.load(std::memory_order_acquire);
        }

        break; // USERS ARE 0, FILES_MAP_BLOCKED is now 1
      }

      init_http_files();

      HttpServer::file_user_count.value.store(0, std::memory_order_release); // free the shared resource

      std::print("[admin] - Received SIGUSR1/2 - finished load ...\n");
    }
    return false;
  }

} // namespace

int main(int, char *[])
{
  sigset_t sigset;
  sigemptyset(&sigset);
  sigaddset(&sigset, SIGTERM);
  sigaddset(&sigset, SIGINT);
  sigaddset(&sigset, SIGUSR1);
  sigaddset(&sigset, SIGUSR2);
  pthread_sigmask(SIG_BLOCK, &sigset, nullptr);

  try
  {
    HttpServer::HOST = std::getenv("HOST");
    HttpServer::HTTP_PORT = std::getenv("HTTP_PORT");
    HttpServer::HTTPS_PORT = std::getenv("HTTPS_PORT");

    const auto actual_cpu_count = get_actual_vcpu_count();

    init_http_files();

    std::println(stderr, "[startup] Initializing Socket AND HTTP workers");

    HttpServer::sockets = std::vector<HttpServer::Socket>(actual_cpu_count);

    for(auto &socket : HttpServer::sockets)
    {
      HttpServer::threads.emplace_back([&socket](std::stop_token) { socket.rx_reciver(); });
    }

    std::println(stderr, "[startup] Started Socket and HTTP workers initialized");

    int signal;
    while(sigwait(&sigset, &signal) == 0)
    {
      if(signal_handler(signal))
      {
        break;
      }
    }

    std::println(stderr, "[finish] Exiting - Shutting down everything");

    // 3. Cleanly join all workers before static destructors run
    for(auto &t : HttpServer::threads)
    {
      if(t.joinable())
        t.join();
    }

    std::this_thread::sleep_for(std::chrono::milliseconds{ 5 });

    std::println(stderr, "[finish] Shut down everything - bye bye");
  }
  catch(std::exception &e)
  {
    std::println(stderr, "[ERROR] - {}", e.what());
  }
  catch(...)
  {
    std::println(stderr, "[FATAL] - unknow exception");
  }

  return 0;
}
