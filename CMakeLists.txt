cmake_minimum_required(VERSION 3.25)
project(HttpServer LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE
      Release
      CACHE STRING "" FORCE)
endif()

# System dependencies (Arch Linux /usr/lib)
find_package(OpenSSL REQUIRED)
find_library(URING_LIB uring REQUIRED)
find_library(DEFLATE_LIB deflate REQUIRED)

# Link-time optimization
include(CheckIPOSupported)
check_ipo_supported(RESULT IPO_SUPPORTED)

add_link_options(-Wl,--gc-sections -Wl,--as-needed -Wl,-O1)

# picohttpparser
add_library(picohttpparser STATIC dependencies/picohttpparser.c)
target_include_directories(picohttpparser
                           PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/dependencies)

# HttpServer library
add_library(HttpServer STATIC src/Socket.cpp src/Http.cpp src/HttpServer.cpp
                              src/Crypto.cpp)

set_target_properties(HttpServer PROPERTIES INTERPROCEDURAL_OPTIMIZATION
                                            ${IPO_SUPPORTED})
target_include_directories(HttpServer PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(
  HttpServer PUBLIC picohttpparser ${URING_LIB} ${DEFLATE_LIB} OpenSSL::SSL
                    OpenSSL::Crypto)

# Executable
add_executable(http_server src/main.cpp)
set_target_properties(http_server PROPERTIES INTERPROCEDURAL_OPTIMIZATION
                                             ${IPO_SUPPORTED})
target_link_libraries(http_server PRIVATE HttpServer)
