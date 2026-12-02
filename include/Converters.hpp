#pragma once

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string_view>

#include "include/Enums.hpp"

namespace HttpServer
{

  inline static constexpr std::array<std::string_view, static_cast<size_t>(ErrorCode::Count)> JSON_ERROR_MESSAGES
      = { { R"({"error":"not found"})", R"({"error":"invalid post id"})", R"({"error":"post not found"})", R"({"error":"missing bearer token"})",
            R"({"error":"invalid or expired token"})", R"({"error":"invalid token payload"})", R"({"error":"malformed JSON body"})", R"({"error":"body is required"})",
            R"({"error":"body must be at most 500 characters"})", R"({"error":"method not allowed"})", R"({"error":"internal server error"})" } };

  inline static std::string_view ErrorCodeErrorMessageStr(const ErrorCode &err)
  {
    return JSON_ERROR_MESSAGES[static_cast<unsigned>(err)];
  }

  inline static std::string_view ErrorCodeHttpStatusStr(const ErrorCode &err)
  {
    switch(err)
    {
    case ErrorCode::UnknownPath:
    case ErrorCode::PostNotFound:
      return "404 Not Found\r\n";
    case ErrorCode::MissingBearerToken:
    case ErrorCode::InvalidOrExpiredToken:
    case ErrorCode::InvalidTokenPayload:
      return "401 Unauthorized\r\n";
    case ErrorCode::MalformedJsonBody:
    case ErrorCode::InvalidPostId:
    case ErrorCode::BodyRequired:
    case ErrorCode::BodyTooLong:
      return "400 Bad Request\r\n";
    case ErrorCode::UnsupportedMethod:
      return "405 Method Not Allowed\r\n";
    case ErrorCode::InternalServerError:
    case ErrorCode::Count:
    default:
      return "500 Internal Server Error\r\n";
    }
  }

  inline static constexpr std::array<std::string_view, static_cast<size_t>(MimeType::Count)> MIME_TYPE_STRINGS
      = { { // text
            "text/plain; charset=utf-8", "text/html; charset=utf-8", "text/css; charset=utf-8", "text/javascript; charset=utf-8", "application/json; charset=utf-8",
            "application/xml; charset=utf-8", "text/csv; charset=utf-8", "text/markdown; charset=utf-8",

            // Images
            "image/x-icon", "image/png", "image/jpeg", "image/gif", "image/svg+xml", "image/webp", "image/avif", "image/bmp", "image/tiff" } };

  inline static constexpr std::string_view MimeTypeContentTypeStr(MimeType mime)
  {
    return MIME_TYPE_STRINGS[static_cast<size_t>(mime)];
  }

  // Packs up to 8 bytes into a uint64_t at compile time (little-endian order)
  consteval uint64_t pack64(std::string_view str)
  {
    if(str.size() > 8)
    {
      throw "Extension exceeds 8 bytes"; // error
    }

    uint64_t result = 0;
    for(std::size_t i = 0; i < str.size(); ++i)
    {
      result |= static_cast<uint64_t>(static_cast<uint8_t>(str[i])) << (i * 8);
    }
    return result;
  }

  static inline uint64_t pack64_rt(std::string_view str)
  {
    uint64_t name;
    char buff[sizeof(uint64_t)];

    unsigned min_size = std::min(str.size(), sizeof(uint64_t));
    std::memset(&buff[0], 0, sizeof(buff));

    for(size_t i = 0; i < min_size; i++)
    {
      buff[i] = str[i];
    }

    std::memcpy(&name, &buff[0], sizeof(uint64_t));
    return name;
  }

  consteval uint64_t operator""_u64(const char *str, std::size_t len)
  {
    return pack64(std::string_view{ str, len });
  }

  inline static MimeType ExtensionToMimeType(std::string_view full_file)
  {
    const auto dot = full_file.rfind('.');

    if(dot != std::string_view::npos)
    {
      switch(pack64_rt(full_file.substr(dot + 1)))
      {
      // Text
      case "txt"_u64:
      case "text"_u64:
      case "log"_u64:
        return MimeType::PlainText;

      case "html"_u64:
      case "htm"_u64:
        return MimeType::HTML;

      case "css"_u64:
        return MimeType::CSS;

      case "js"_u64:
      case "mjs"_u64:
        return MimeType::JavaScript;

      case "json"_u64:
      case "map"_u64:
        return MimeType::JSON;

      case "xml"_u64:
        return MimeType::XML;

      case "csv"_u64:
        return MimeType::CSV;

      case "md"_u64:
      case "markdown"_u64:
        return MimeType::Markdown;

      // Images
      case "ico"_u64:
        return MimeType::ICO;

      case "png"_u64:
        return MimeType::PNG;

      case "jpg"_u64:
      case "jpeg"_u64:
      case "jfif"_u64:
        return MimeType::JPEG;

      case "gif"_u64:
        return MimeType::GIF;

      case "svg"_u64:
        return MimeType::SVG;

      case "webp"_u64:
        return MimeType::WebP;

      case "avif"_u64:
        return MimeType::AVIF;

      case "bmp"_u64:
        return MimeType::BMP;

      case "tif"_u64:
      case "tiff"_u64:
        return MimeType::TIFF;

      default:
        return MimeType::Count;
      }
    }

    return MimeType::Count;
  }

  inline static MethodEnum toMethodEnum(std::string_view view)
  {
    // clang-format off
    if (view == "GET") {return MethodEnum::GET;}
    else if (view == "POST") {return MethodEnum::POST;}
    else if (view == "PUT") {return MethodEnum::PUT;}
    else if (view == "DELETE") {return MethodEnum::DELETE;}
    else {return MethodEnum::INVALID;}
    // clang-format on
  }

} // namespace HttpServer
