#pragma once

#include <cstdint>

namespace HttpServer
{

  enum class desc_event : uint8_t
  {
    INVALID,
    LISTEN,
    ACCEPT,
    PROCESSING,
    SENT
  };

  enum class ErrorCode : uint8_t
  {
    UnknownPath,
    InvalidPostId,
    PostNotFound,
    MissingBearerToken,
    InvalidOrExpiredToken,
    InvalidTokenPayload,
    MalformedJsonBody,
    BodyRequired,
    BodyTooLong,
    UnsupportedMethod,
    InternalServerError,
    // count
    Count
  };

  enum class MimeType : uint8_t
  {
    // text
    PlainText,
    HTML,
    CSS,
    JavaScript,
    JSON,
    XML,
    CSV,
    Markdown,

    // Images
    ICO,
    PNG,
    JPEG,
    GIF,
    SVG,
    WebP,
    AVIF,
    BMP,
    TIFF,

    Count
  };

  enum class HeadState : uint8_t
  {
    COMPLETE,
    INCOMPLETE,
    MALFORMED
  };

  enum class AuthPolicy : uint8_t
  {
    NONE,
    OPTIONAL,
    REQUIRED,
    ERROR
  };

  enum class MethodEnum : uint8_t
  {
    GET,
    POST,
    PUT,
    DELETE,
    INVALID,
  };

  enum class Compression : uint8_t
  {
    NONE,
    GZIP,
    COUNT
  };

} // namespace HttpServer
