#include "smithos/managers/application_manager.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/ipc/logind_session.hpp"
#include "smithos/ipc/session_broker_client.hpp"
#include "smithos/security/security_runtime.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <vector>
#include <algorithm>
#include <string>
#include <unistd.h>
#include <sys/wait.h>
#include <cerrno>
#include <pwd.h>
#include <charconv>
#include <fcntl.h>
#include <sys/stat.h>

namespace smithos::managers {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::system::ApplicationInfo;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

namespace fs = std::filesystem;

namespace {
static bool parseApplicationPid(const std::string& raw, int& pid) {
    const char* begin = raw.data();
    const char* end = begin + raw.size();
    const auto parsed = std::from_chars(begin, end, pid, 10);
    return !raw.empty() && parsed.ec == std::errc{} &&
           parsed.ptr == end && pid > 0;
}

bool validDesktopId(const std::string& id) {
    if (id.empty() || id.size() > 255 || id == "." || id == "..") return false;
    for (unsigned char ch : id) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-'))
            return false;
    }
    return true;
}

bool validPackageName(const std::string& packageName) {
    if (packageName.empty() || packageName.size() > 128) return false;
    const auto isLowerOrDigit = [](unsigned char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9');
    };
    if (!isLowerOrDigit(static_cast<unsigned char>(packageName.front()))) return false;

    bool architecture = false;
    bool architectureHasCharacter = false;
    for (unsigned char ch : packageName) {
        if (ch == ':') {
            if (architecture) return false;
            architecture = true;
            continue;
        }
        if (architecture) {
            if (!isLowerOrDigit(ch) && ch != '-') return false;
            if (!architectureHasCharacter && !isLowerOrDigit(ch)) return false;
            architectureHasCharacter = true;
        } else if (!isLowerOrDigit(ch) && ch != '+' && ch != '.' && ch != '-') {
            return false;
        }
    }
    if (architecture && !architectureHasCharacter) return false;
    const unsigned char last = static_cast<unsigned char>(packageName.back());
    return isLowerOrDigit(last);
}

Result<void> runAptPackageAction(const std::string& action, const std::string& packageName) {
    if (!validPackageName(packageName)) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "invalid Debian package name"));
    }
    const pid_t pid = fork();
    if (pid < 0) return Result<void>(SmithError::fromErrno(errno));
    if (pid == 0) {
        execl("/usr/bin/apt-get", "apt-get", action.c_str(), "-y", "--",
              packageName.c_str(), static_cast<char*>(nullptr));
        _exit(errno == ENOENT ? 127 : 126);
    }

    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) return Result<void>(SmithError::fromErrno(errno));
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        const int exitCode = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
        return Result<void>(SmithError(ErrorCategory::Service, exitCode,
            "apt-get " + action + " failed for package: " + packageName));
    }
    return Result<void>(SmithError::Ok());
}
} // namespace

class ApplicationManager::ApplicationCapabilityImpl {
public:
    static std::vector<std::string> getDesktopDirs() {
        // This manager is a privileged system daemon. Never honor
        // XDG_DATA_DIRS from its inherited environment: it may point the
        // daemon at attacker-controlled desktop files. Until application
        // discovery is performed by a verified user-session broker, inspect
        // only the fixed, administrator-managed system application roots.
        return {
            "/usr/local/share/applications",
            "/usr/share/applications"
        };
    }

    static ApplicationInfo parseDesktopFile(const fs::path& path) {
        ApplicationInfo info;
        info.id = path.stem().string();
        info.name = info.id;
        info.exec = "";
        info.icon = "";
        info.terminal = false;
        info.categories.clear();
        info.description = "";
        info.desktopFilePath = path.string();

        constexpr std::size_t maximumDesktopFileSize = 256 * 1024;
        const int desktopFd = open(path.c_str(),
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (desktopFd < 0) return info;
        struct stat metadata{};
        if (fstat(desktopFd, &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
            metadata.st_uid != 0 || (metadata.st_mode & 0022) != 0 ||
            metadata.st_size < 0 ||
            static_cast<uint64_t>(metadata.st_size) > maximumDesktopFileSize) {
            close(desktopFd);
            return info;
        }

        std::string desktopContents;
        desktopContents.reserve(static_cast<std::size_t>(metadata.st_size));
        char buffer[4096];
        while (desktopContents.size() <= maximumDesktopFileSize) {
            const ssize_t count = read(desktopFd, buffer, sizeof(buffer));
            if (count < 0) {
                if (errno == EINTR) continue;
                close(desktopFd);
                return info;
            }
            if (count == 0) break;
            if (desktopContents.size() + static_cast<std::size_t>(count) >
                maximumDesktopFileSize) {
                close(desktopFd);
                return info;
            }
            desktopContents.append(buffer, static_cast<std::size_t>(count));
        }
        close(desktopFd);

        std::istringstream file(desktopContents);
        std::string line;
        bool inDesktopEntry = false;
        bool hasApplicationType = false;
        bool isApplicationType = false;
        bool hidden = false;
        bool noDisplay = false;
        bool dbusActivatable = false;
        bool unsupportedWorkingDirectory = false;

        while (std::getline(file, line)) {
            if (line == "[Desktop Entry]") {
                inDesktopEntry = true;
                continue;
            }
            if (line.size() > 0 && line[0] == '[' && line != "[Desktop Entry]") {
                inDesktopEntry = false;
                continue;
            }
            if (!inDesktopEntry) continue;

            size_t eq = line.find('=');
            if (eq == std::string::npos) continue;
            std::string key = line.substr(0, eq);
            std::string value = line.substr(eq + 1);

            if (key == "Type") {
                hasApplicationType = true;
                isApplicationType = (value == "Application");
            }
            else if (key == "Hidden") hidden = (value == "true");
            else if (key == "NoDisplay") noDisplay = (value == "true");
            else if (key == "Name") info.name = value;
            else if (key == "Exec") info.exec = value;
            else if (key == "Icon") info.icon = value;
            else if (key == "Terminal") info.terminal = (value == "true");
            else if (key == "DBusActivatable") dbusActivatable = (value == "true");
            else if (key == "Path") unsupportedWorkingDirectory = !value.empty();
            else if (key == "Categories") {
                std::stringstream ss(value);
                std::string cat;
                while (std::getline(ss, cat, ';')) {
                    if (!cat.empty()) info.categories.push_back(cat);
                }
            }
            else if (key == "Comment") info.description = value;
        }

        // Desktop entries that are hidden, explicitly non-application
        // types, or missing the required Type key must never be launchable.
        // The full desktop-entry specification parser is intentionally not
        // approximated here; unsupported entries remain discoverable by ID
        // but have no executable action.
        if (!hasApplicationType || !isApplicationType || hidden || noDisplay ||
            info.terminal || dbusActivatable || unsupportedWorkingDirectory) {
            info.exec.clear();
        }

        return info;
    }

    Result<std::vector<ApplicationInfo>> listApplications() {
        constexpr std::size_t maximumApplications = 10000;
        constexpr std::size_t maximumEntriesPerDirectory = 100000;
        std::vector<ApplicationInfo> result;
        try {
            for (const auto& dir : getDesktopDirs()) {
                std::error_code directoryError;
                const bool isDirectory = fs::is_directory(dir, directoryError);
                if (directoryError) {
                    if (directoryError == std::errc::no_such_file_or_directory) continue;
                    return Result<std::vector<ApplicationInfo>>(SmithError(
                        ErrorCategory::Io, directoryError.value(),
                        "failed to inspect application directory " + dir + ": " +
                            directoryError.message()));
                }
                if (!isDirectory) continue;

                fs::directory_iterator entry(dir, directoryError);
                const fs::directory_iterator end;
                if (directoryError) {
                    return Result<std::vector<ApplicationInfo>>(SmithError(
                        ErrorCategory::Io, directoryError.value(),
                        "failed to enumerate application directory " + dir + ": " +
                            directoryError.message()));
                }

                std::size_t entriesVisited = 0;
                while (entry != end) {
                    if (++entriesVisited > maximumEntriesPerDirectory) {
                        return Result<std::vector<ApplicationInfo>>(SmithError(
                            ErrorCategory::InvalidArgument, E2BIG,
                            "application directory exceeds the 100000-entry safety limit: " + dir));
                    }

                    std::error_code typeError;
                    if (entry->path().extension() == ".desktop" &&
                        !entry->is_symlink(typeError) && !typeError) {
                        if (result.size() >= maximumApplications) {
                            return Result<std::vector<ApplicationInfo>>(SmithError(
                                ErrorCategory::InvalidArgument, E2BIG,
                                "application discovery exceeds the 10000-application safety limit"));
                        }
                        result.push_back(parseDesktopFile(entry->path()));
                    } else if (typeError) {
                        return Result<std::vector<ApplicationInfo>>(SmithError(
                            ErrorCategory::Io, typeError.value(),
                            "failed to inspect desktop entry: " + typeError.message()));
                    }

                    entry.increment(directoryError);
                    if (directoryError) {
                        return Result<std::vector<ApplicationInfo>>(SmithError(
                            ErrorCategory::Io, directoryError.value(),
                            "failed while enumerating " + dir + ": " + directoryError.message()));
                    }
                }
            }
            return Result<std::vector<ApplicationInfo>>(std::move(result));
        } catch (const std::exception& ex) {
            return Result<std::vector<ApplicationInfo>>(SmithError(ErrorCategory::Io, 0, ex.what()));
        }
    }

    Result<ApplicationInfo> getApplicationInfo(const std::string& id) {
        if (!validDesktopId(id)) {
            return Result<ApplicationInfo>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid desktop application ID"));
        }
        for (const auto& dir : getDesktopDirs()) {
            fs::path path = fs::path(dir) / (id + ".desktop");
            std::error_code statusError;
            const fs::file_status status = fs::symlink_status(path, statusError);
            if (statusError == std::errc::no_such_file_or_directory) continue;
            if (statusError) {
                return Result<ApplicationInfo>(SmithError(ErrorCategory::Io,
                    statusError.value(), "failed to inspect desktop entry: " + statusError.message()));
            }
            if (fs::is_symlink(status) || !fs::is_regular_file(status)) {
                return Result<ApplicationInfo>(SmithError(ErrorCategory::Permission, ELOOP,
                    "desktop entry must be a regular non-symlink file"));
            }
            return Result<ApplicationInfo>(parseDesktopFile(path));
        }
        return Result<ApplicationInfo>(SmithError(ErrorCategory::NotFound, 0,
            "application not found: " + id));
    }

    Result<int> launchApplicationInSession(
        const std::string& id,
        const smithos::ipc::VerifiedUserSession& session,
        const smithos::ipc::DBusCallContext& requester,
        uint32_t* brokerRequestId) {
        auto appResult = getApplicationInfo(id);
        if (!appResult.ok()) return Result<int>(appResult.error());

        const ApplicationInfo& app = appResult.value();
        if (app.exec.empty()) {
            return Result<int>(SmithError(ErrorCategory::InvalidArgument, 0,
                "application has no exec command: " + id));
        }
        if (app.exec.find_first_of("\"'\\\n\r") != std::string::npos) {
            return Result<int>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "desktop Exec quoting, escaping, or multiline commands are not supported"));
        }

        std::vector<std::string> parts;
        std::stringstream stream(app.exec);
        std::string part;
        std::size_t totalArgumentBytes = 0;
        while (stream >> part) {
            if (part == "%f" || part == "%u" || part == "%F" || part == "%U")
                continue;
            if (part.find('%') != std::string::npos)
                return Result<int>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                    "unsupported or embedded desktop Exec field code"));
            if (part.size() > smithos::ipc::session_broker::kMaximumArgumentBytes ||
                totalArgumentBytes > smithos::ipc::session_broker::kMaximumTotalArgumentBytes - part.size() ||
                parts.size() >= smithos::ipc::session_broker::kMaximumArgumentCount + 1)
                return Result<int>(SmithError(ErrorCategory::InvalidArgument, E2BIG,
                    "desktop Exec arguments exceed session broker limits"));
            totalArgumentBytes += part.size();
            parts.push_back(part);
        }
        if (parts.empty() || parts.front().empty() || parts.front().front() != '/')
            return Result<int>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "desktop Exec must begin with an absolute executable path"));

        // Desktop-entry parsing can take time. Recheck the original PID
        // incarnation and its logind session immediately before opening the
        // broker connection, so a reused PID cannot redirect an approval.
        auto finalStart = smithos::ipc::getProcessStartTimeTicks(
            static_cast<pid_t>(requester.processId),
            static_cast<uid_t>(requester.userId));
        if (!finalStart.ok() || finalStart.value() != requester.processStartTimeTicks)
            return Result<int>(SmithError(ErrorCategory::Permission, 0,
                "original requester process changed before broker launch"));
        auto finalSession = smithos::ipc::resolveGraphicalSession(
            static_cast<pid_t>(requester.processId),
            static_cast<uid_t>(requester.userId));
        if (!finalSession.ok() || finalSession.value().sessionId != session.sessionId)
            return Result<int>(SmithError(ErrorCategory::Permission, 0,
                "original requester graphical session changed before broker launch"));

        std::vector<std::string> arguments(parts.begin() + 1, parts.end());
        return smithos::ipc::session_broker::launchInVerifiedSession(
            session, parts.front(), arguments, 0, brokerRequestId);
    }

    Result<int> launchApplication(const std::string& id) {
        (void)id;
        // This legacy entry point has no verified requester/session context.
        // It must never fork/exec directly, even when the daemon itself runs
        // unprivileged: doing so would bypass the per-session broker and leave
        // no trustworthy process-incarnation receipt for the runtime.
        return Result<int>(SmithError(ErrorCategory::Service, ENOTSUP,
            "direct application launch is disabled; launch through the verified per-session broker"));
    }
    Result<void> terminateApplication(int pid) {
        (void)pid;
        // The legacy D-Bus API accepts only a PID. That is insufficient to
        // establish process ownership or protect against PID reuse. The
        // runtime termination controller requires a tracked PID + start-time
        // incarnation and pidfd; until that controller is wired into this
        // manager, refuse this legacy operation rather than signal by PID.
        return Result<void>(SmithError(ErrorCategory::Service, ENOTSUP,
            "PID-only application termination is disabled; a tracked process incarnation is required"));
    }

    Result<void> installPackage(const std::string& packageName) {
        return runAptPackageAction("install", packageName);
    }

    Result<void> removePackage(const std::string& packageName) {
        return runAptPackageAction("remove", packageName);
    }

    Result<std::vector<std::string>> getInstalledPackages() {
        std::vector<std::string> packages;
        int pipefd[2];
        if (pipe2(pipefd, O_CLOEXEC) != 0)
            return Result<std::vector<std::string>>(SmithError::fromErrno(errno));

        const pid_t pid = fork();
        if (pid < 0) {
            const int error = errno;
            close(pipefd[0]);
            close(pipefd[1]);
            return Result<std::vector<std::string>>(SmithError::fromErrno(error));
        }
        if (pid == 0) {
            close(pipefd[0]);
            if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(126);
            close(pipefd[1]);
            execl("/usr/bin/dpkg-query", "dpkg-query", "-f=${Package}\\n", "-W",
                  static_cast<char*>(nullptr));
            _exit(errno == ENOENT ? 127 : 126);
        }

        close(pipefd[1]);
        std::string output;
        constexpr size_t maximumPackageOutput = 8 * 1024 * 1024;
        bool outputTruncated = false;
        char buffer[4096];
        ssize_t count = 0;
        int readError = 0;
        for (;;) {
            count = read(pipefd[0], buffer, sizeof(buffer));
            if (count < 0 && errno == EINTR) continue;
            if (count < 0) {
                readError = errno;
                break;
            }
            if (count == 0) break;

            // Drain all child output but bound memory consumption. A normal
            // dpkg-query package list is far smaller than this limit.
            const size_t available = maximumPackageOutput > output.size()
                ? maximumPackageOutput - output.size() : 0;
            const size_t captured = std::min(available, static_cast<size_t>(count));
            if (captured > 0) output.append(buffer, captured);
            if (captured < static_cast<size_t>(count)) outputTruncated = true;
        }
        close(pipefd[0]);

        int status = 0;
        pid_t waited;
        do {
            waited = waitpid(pid, &status, 0);
        } while (waited < 0 && errno == EINTR);
        if (waited < 0) return Result<std::vector<std::string>>(SmithError::fromErrno(errno));
        if (readError != 0) return Result<std::vector<std::string>>(SmithError::fromErrno(readError));
        if (outputTruncated) return Result<std::vector<std::string>>(SmithError(
            ErrorCategory::InvalidArgument, EFBIG,
            "installed package listing exceeds the 8 MiB output limit"));
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
            return Result<std::vector<std::string>>(SmithError(ErrorCategory::Service,
                WIFEXITED(status) ? WEXITSTATUS(status) : 128,
                "dpkg-query failed to list installed packages"));

        std::stringstream lines(output);
        std::string package;
        while (std::getline(lines, package)) {
            if (!package.empty()) packages.push_back(std::move(package));
        }
        return Result<std::vector<std::string>>(std::move(packages));
    }
};

ApplicationManager::ApplicationManager()
    : ManagerService("applications", "org.smithos.ApplicationManager", "/org/smithos/ApplicationManager"),
      impl_(std::make_unique<ApplicationCapabilityImpl>()) {}

Result<void> ApplicationManager::registerSecurityOperations() {
    if (!securityRuntime()) {
        return Result<void>(SmithError(ErrorCategory::Service, 0,
            "application manager has no shared security runtime"));
    }

    auto registered = securityRuntime()->registerContextResultApprovedOperation(
        "application.launch",
        [this](const smithos::ipc::DBusCallContext& requester,
               const std::vector<smithos::ipc::DBusValue>& args,
               const std::string& approvalRequestId)
            -> Result<std::vector<smithos::ipc::DBusValue>> {
            if (!requester.hasUnixUser || !requester.hasUnixProcess ||
                requester.processId == 0 || requester.userId == 0 ||
                requester.processStartTimeTicks == 0) {
                return SmithError(ErrorCategory::Permission, 0,
                    "application.launch requires the original verified requester context");
            }
            auto currentStart = smithos::ipc::getProcessStartTimeTicks(
                static_cast<pid_t>(requester.processId),
                static_cast<uid_t>(requester.userId));
            if (!currentStart.ok() ||
                currentStart.value() != requester.processStartTimeTicks) {
                return SmithError(ErrorCategory::Permission, 0,
                    "original requester process exited or PID was reused before launch");
            }
            auto session = smithos::ipc::resolveGraphicalSession(
                static_cast<pid_t>(requester.processId),
                static_cast<uid_t>(requester.userId));
            if (!session.ok()) return session.error();
            if (args.size() != 1 || !std::holds_alternative<std::string>(args[0])) {
                return SmithError(ErrorCategory::InvalidArgument, 0,
                    "application.launch expects one application ID");
            }

            const std::string applicationId = std::get<std::string>(args[0]);
            return executeApprovedMutation("application.launch", [&]()
                -> Result<std::vector<smithos::ipc::DBusValue>> {
                uint32_t brokerRequestId = 0;
                // The production composition does not yet provide a verified
                // per-session isolation enforcer. Never dispatch an approved
                // application to the broker without enforcing its isolation
                // profile first. Approval is authorization, not sandboxing.
                // Keep the failure inside the audited result path below.
                auto process = Result<int>(SmithError(
                    ErrorCategory::Service, ENOTSUP,
                    "application launch is disabled until per-session isolation enforcement is configured and verified"));
                const std::string auditUser = std::to_string(requester.userId);
                const std::string launchAuditContext =
                    "approval_request_id=" + approvalRequestId +
                    "; application=" + applicationId +
                    "; session=" + session.value().sessionId +
                    "; requester_pid=" + std::to_string(requester.processId) +
                    "; broker_request_id=" + std::to_string(brokerRequestId) +
                    "; requester_start_ticks=" +
                        std::to_string(requester.processStartTimeTicks);
                if (!process.ok()) {
                    auto audit = securityRuntime()->auditLogger().logToolExecution(
                        auditUser, "applications", "application.launch",
                        launchAuditContext, false, process.error().message());
                    if (!audit.ok()) {
                        return SmithError(ErrorCategory::Database, audit.error().code(),
                            "launch failed and its outcome could not be audited: " +
                            audit.error().message());
                    }
                    return process.error();
                }

                // Capture the launched process incarnation immediately. A PID
                // without its kernel start-time is not a safe execution identity.
                auto processStart = smithos::ipc::getProcessStartTimeTicks(
                    static_cast<pid_t>(process.value()),
                    static_cast<uid_t>(requester.userId));
                const uint64_t processStartTicks =
                    processStart.ok() ? processStart.value() : 0;

                auto audit = securityRuntime()->auditLogger().logToolExecution(
                    auditUser, "applications", "application.launch",
                    launchAuditContext + "; pid=" + std::to_string(process.value()) +
                        "; process_start_ticks=" + std::to_string(processStartTicks),
                    true);
                if (!audit.ok()) {
                    return SmithError(ErrorCategory::Database, audit.error().code(),
                        "application launched as PID " + std::to_string(process.value()) +
                        " but launch-result auditing failed: " + audit.error().message());
                }

                // A zero start-time explicitly signals that the broker launched
                // the process but its durable identity could not be captured.
                // The coordinator must refuse to mark such a receipt Running.
                return std::vector<smithos::ipc::DBusValue>{
                    brokerRequestId, static_cast<int32_t>(process.value()),
                    processStartTicks};
            });
        });
    if (!registered.ok()) return registered;

    registered = securityRuntime()->registerContextApprovedOperation(
        "application.terminate",
        [this](const smithos::ipc::DBusCallContext& requester,
               const std::vector<smithos::ipc::DBusValue>& args,
               const std::string&) -> Result<void> {
            if (args.size() != 1 || !std::holds_alternative<std::uint64_t>(args[0])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "application.terminate expects one execution ID"));
            }
            if (!executionTerminateHandler_) {
                return Result<void>(SmithError(ErrorCategory::Service, ENOTSUP,
                    "application execution termination runtime is unavailable"));
            }
            return executeApprovedMutation("application.terminate", [&] {
                return executionTerminateHandler_(std::get<std::uint64_t>(args[0]), requester);
            });
        });
    if (!registered.ok()) return registered;

    registered = securityRuntime()->registerApprovedOperation(
        "application.install",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 1 || !std::holds_alternative<std::string>(args[0])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "application.install expects one package name"));
            }
            return executeApprovedMutation("application.install", [&] {
                return installPackage(std::get<std::string>(args[0]));
            });
        });
    if (!registered.ok()) return registered;

    return securityRuntime()->registerApprovedOperation(
        "application.remove",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 1 || !std::holds_alternative<std::string>(args[0])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "application.remove expects one package name"));
            }
            return executeApprovedMutation("application.remove", [&] {
                return removePackage(std::get<std::string>(args[0]));
            });
        });
}

Result<void> ApplicationManager::registerMethods() {
    std::vector<DBusMethodInfo> methods = {
        {"ListApplications", "", "as",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             auto res = listApplications();
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             std::vector<std::string> out;
             for (const auto& a : res.value()) out.push_back(a.id);
             return Result<std::vector<std::string>>(std::move(out));
         }},
        {"GetApplicationInfo", "s", "s",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "GetApplicationInfo expects one desktop ID"));
             auto res = getApplicationInfo(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value().id});
         }},
        {"RequestApplicationLaunch", "ss", "t",
         DBusMethodInfo::LegacyHandler{},
         DBusMethodInfo::TypedHandler{},
         [this](const smithos::ipc::DBusCallContext& caller,
                const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (args.size() != 2 ||
                 !std::holds_alternative<std::string>(args[0]) ||
                 !std::holds_alternative<std::string>(args[1])) {
                 return SmithError(ErrorCategory::InvalidArgument, EINVAL,
                     "RequestApplicationLaunch expects application ID and correlation ID");
             }
             if (!executionLaunchHandler_) {
                 return SmithError(ErrorCategory::Service, ENOTSUP,
                     "application execution runtime is unavailable");
             }
             auto requested = executionLaunchHandler_(
                 std::get<std::string>(args[0]),
                 std::get<std::string>(args[1]), caller);
             if (!requested.ok()) return requested.error();
             return std::vector<smithos::ipc::DBusValue>{
                 static_cast<std::uint64_t>(requested.value())};
         }},
        {"GetApplicationExecution", "t", "tssuut",
         DBusMethodInfo::LegacyHandler{},
         DBusMethodInfo::TypedHandler{},
         [this](const smithos::ipc::DBusCallContext& caller,
                const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (args.size() != 1 || !std::holds_alternative<std::uint64_t>(args[0])) {
                 return SmithError(ErrorCategory::InvalidArgument, EINVAL,
                     "GetApplicationExecution expects one execution ID");
             }
             if (!executionQueryHandler_) {
                 return SmithError(ErrorCategory::Service, ENOTSUP,
                     "application execution runtime is unavailable");
             }
             return executionQueryHandler_(std::get<std::uint64_t>(args[0]), caller);
         }},
        {"RequestApplicationTermination", "t", "",
         DBusMethodInfo::LegacyHandler{},
         DBusMethodInfo::TypedHandler{},
         [this](const smithos::ipc::DBusCallContext& caller,
                const std::vector<smithos::ipc::DBusValue>& args)
             -> Result<std::vector<smithos::ipc::DBusValue>> {
             if (args.size() != 1 || !std::holds_alternative<std::uint64_t>(args[0])) {
                 return SmithError(ErrorCategory::InvalidArgument, EINVAL,
                     "RequestApplicationTermination expects one execution ID");
             }
             if (!executionTerminateHandler_) {
                 return SmithError(ErrorCategory::Service, ENOTSUP,
                     "application execution termination runtime is unavailable");
             }
             auto terminated = executionTerminateHandler_(
                 std::get<std::uint64_t>(args[0]), caller);
             if (!terminated.ok()) return terminated.error();
             return std::vector<smithos::ipc::DBusValue>{};
         }},
        {"LaunchApplication", "s", "i",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "LaunchApplication expects one desktop ID"));
             auto res = launchApplication(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({std::to_string(res.value())});
         }},
        {"TerminateApplication", "i", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             int pid = 0;
             if (args.size() != 1 || !parseApplicationPid(args[0], pid)) {
                 return Result<std::vector<std::string>>(SmithError(
                     ErrorCategory::InvalidArgument, 0,
                     "TerminateApplication requires a valid positive PID"));
             }
             auto res = terminateApplication(pid);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"InstallPackage", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "InstallPackage expects one package name"));
             auto res = installPackage(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"RemovePackage", "s", "",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "RemovePackage expects one package name"));
             auto res = removePackage(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>(std::vector<std::string>{});
         }},
        {"GetInstalledPackages", "", "as",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             return getInstalledPackages();
         }},
    };

    std::vector<DBusSignalInfo> signals = {
        {"ApplicationLaunched", "si"},
        {"ApplicationTerminated", "i"},
        {"PackageInstalled", "s"},
        {"PackageRemoved", "s"},
    };

    return dbus().registerObject(dbusPath(), dbusInterface(), methods, signals);
}

Result<void> ApplicationManager::unregisterMethods() {
    return dbus().unregisterObject(dbusPath());
}

Result<std::vector<ApplicationInfo>> ApplicationManager::listApplications() {
    return impl_->listApplications();
}

Result<ApplicationInfo> ApplicationManager::getApplicationInfo(const std::string& id) {
    return impl_->getApplicationInfo(id);
}

Result<int> ApplicationManager::launchApplication(const std::string& id) {
    if (!isApprovedMutation("application.launch")) return Result<int>(directMutationDenied("application.launch"));
    return impl_->launchApplication(id);
}

Result<void> ApplicationManager::terminateApplication(int pid) {
    if (!isApprovedMutation("application.terminate")) return Result<void>(directMutationDenied("application.terminate"));
    return impl_->terminateApplication(pid);
}

Result<void> ApplicationManager::installPackage(const std::string& packageName) {
    if (!isApprovedMutation("application.install")) return Result<void>(directMutationDenied("application.install"));
    return impl_->installPackage(packageName);
}

Result<void> ApplicationManager::removePackage(const std::string& packageName) {
    if (!isApprovedMutation("application.remove")) return Result<void>(directMutationDenied("application.remove"));
    return impl_->removePackage(packageName);
}

Result<std::vector<std::string>> ApplicationManager::getInstalledPackages() {
    return impl_->getInstalledPackages();
}

ApplicationManager::~ApplicationManager() = default;

}
