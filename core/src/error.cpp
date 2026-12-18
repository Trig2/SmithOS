#include "smithos/core/error.hpp"

#include <cerrno>
#include <cstring>
#include <system_error>

namespace smithos::core {

SmithError SmithError::fromErrno(int errnum) {
    ErrorCategory category = ErrorCategory::Io;
    switch (errnum) {
        case ENOENT: category = ErrorCategory::NotFound; break;
        case EACCES:
        case EPERM: category = ErrorCategory::Permission; break;
        case EINVAL: category = ErrorCategory::InvalidArgument; break;
        default: category = ErrorCategory::Io; break;
    }
    return SmithError(category, errnum, std::strerror(errnum));
}

}
