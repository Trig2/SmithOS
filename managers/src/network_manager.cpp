#include "smithos/managers/network_manager.hpp"
#include "smithos/core/error.hpp"
#include "smithos/core/logging.hpp"
#include "smithos/ipc/dbus.hpp"
#include "smithos/security/security_runtime.hpp"

#include <ifaddrs.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <fstream>
#include <sstream>
#include <set>
#include <vector>
#include <string>
#include <filesystem>
#include <cstring>
#include <atomic>
#include <charconv>
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace smithos::managers {

using smithos::core::ErrorCategory;
using smithos::core::Result;
using smithos::core::SmithError;
using smithos::ipc::DBusMethodInfo;
using smithos::ipc::DBusSignalInfo;

static std::string readFile(const std::string& path) {
    constexpr std::size_t maximumNetworkRead = 64 * 1024;
    std::ifstream file(path, std::ios::in | std::ios::binary);
    if (!file) return "";
    std::string content(maximumNetworkRead + 1, '\0');
    file.read(content.data(), static_cast<std::streamsize>(content.size()));
    const std::streamsize bytesRead = file.gcount();
    if (file.bad() || bytesRead < 0 ||
        static_cast<std::size_t>(bytesRead) > maximumNetworkRead) return "";
    content.resize(static_cast<std::size_t>(bytesRead));
    return content;
}

static bool parseByteCounter(const std::string& raw, uint64_t& value) {
    const char* begin = raw.data();
    const char* end = begin + raw.size();
    while (begin != end && (*begin == ' ' || *begin == '\t' ||
           *begin == '\n' || *begin == '\r')) ++begin;
    while (end != begin && (end[-1] == ' ' || end[-1] == '\t' ||
           end[-1] == '\n' || end[-1] == '\r')) --end;
    if (begin == end) return false;
    const auto parsed = std::from_chars(begin, end, value, 10);
    return parsed.ec == std::errc{} && parsed.ptr == end;
}

static std::vector<std::string> split(const std::string& s, char delim) {
    std::vector<std::string> result;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, delim)) {
        result.push_back(item);
    }
    return result;
}

static Result<void> runNetworkCommand(const std::vector<std::string>& arguments) {
    if (arguments.empty()) {
        return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
            "network command cannot be empty"));
    }
    // Prepare all dynamic storage before fork. The daemon is multithreaded;
    // allocating in the child before exec can deadlock on inherited allocator
    // locks held by threads that no longer exist after fork.
    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (const auto& argument : arguments)
        argv.push_back(const_cast<char*>(argument.c_str()));
    argv.push_back(nullptr);
    const std::string executable = arguments.front() == "ip"
        ? "/usr/sbin/ip" : "/usr/sbin/dhclient";

    const pid_t pid = fork();
    if (pid < 0) return Result<void>(SmithError::fromErrno(errno));
    if (pid == 0) {
        execv(executable.c_str(), argv.data());
        _exit(errno == ENOENT ? 127 : 126);
    }
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited < 0) return Result<void>(SmithError::fromErrno(errno));
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        const int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
        return Result<void>(SmithError(ErrorCategory::Io, code,
            "network command failed: " + arguments.front()));
    }
    return Result<void>(SmithError::Ok());
}

static Result<bool> interfaceAlreadyHasAddress(const std::string& interface,
                                               const std::string& address,
                                               int prefix) {
    struct ifaddrs* addresses = nullptr;
    if (getifaddrs(&addresses) != 0)
        return Result<bool>(SmithError::fromErrno(errno));
    bool found = false;
    for (const struct ifaddrs* entry = addresses; entry; entry = entry->ifa_next) {
        if (!entry->ifa_addr || !entry->ifa_netmask ||
            entry->ifa_addr->sa_family != AF_INET ||
            entry->ifa_netmask->sa_family != AF_INET ||
            interface != entry->ifa_name) continue;

        const auto* current = reinterpret_cast<const sockaddr_in*>(entry->ifa_addr);
        const auto* maskAddress = reinterpret_cast<const sockaddr_in*>(entry->ifa_netmask);
        const uint32_t mask = ntohl(maskAddress->sin_addr.s_addr);
        int currentPrefix = 0;
        bool zeroSeen = false;
        bool contiguous = true;
        for (int bit = 31; bit >= 0; --bit) {
            const bool set = (mask & (uint32_t{1} << bit)) != 0;
            if (!set) zeroSeen = true;
            else if (zeroSeen) contiguous = false;
            if (set) ++currentPrefix;
        }
        in_addr requested{};
        if (contiguous && currentPrefix == prefix &&
            inet_pton(AF_INET, address.c_str(), &requested) == 1 &&
            current->sin_addr.s_addr == requested.s_addr) {
            found = true;
            break;
        }
    }
    freeifaddrs(addresses);
    return Result<bool>(found);
}

static bool validInterfaceNameSyntax(const std::string& name) {
    if (name.empty() || name.size() >= IFNAMSIZ) return false;
    for (unsigned char ch : name) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.')) {
            return false;
        }
    }
    return name != "." && name != "..";
}

static bool validInterfaceName(const std::string& name) {
    return validInterfaceNameSyntax(name) && if_nametoindex(name.c_str()) != 0;
}

class NetworkManager::NetworkCapabilityImpl {
public:
    Result<std::vector<std::string>> listInterfaces() {
        constexpr std::size_t maximumInterfaces = 1024;
        std::vector<std::string> result;
        std::set<std::string> seen;

        struct ifaddrs* ifaddr = nullptr;
        if (getifaddrs(&ifaddr) != 0) {
            return Result<std::vector<std::string>>(SmithError::fromErrno(errno));
        }

        for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || !ifa->ifa_name) continue;
            if (ifa->ifa_addr->sa_family != AF_INET && ifa->ifa_addr->sa_family != AF_INET6) continue;

            const std::string name(ifa->ifa_name);
            if (!validInterfaceNameSyntax(name) || !seen.insert(name).second) continue;
            if (result.size() >= maximumInterfaces) {
                freeifaddrs(ifaddr);
                return Result<std::vector<std::string>>(SmithError(
                    ErrorCategory::InvalidArgument, E2BIG,
                    "network interface enumeration exceeds the 1024-interface safety limit"));
            }
            result.push_back(name);
        }

        freeifaddrs(ifaddr);
        return Result<std::vector<std::string>>(std::move(result));
    }

    Result<std::string> getInterfaceInfo(const std::string& interface) {
        if (!validInterfaceNameSyntax(interface)) {
            return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, EINVAL,
                "invalid network interface name"));
        }
        struct ifaddrs* ifaddr;
        if (getifaddrs(&ifaddr) != 0) {
            return Result<std::string>(SmithError::fromErrno(errno));
        }

        std::stringstream ss;
        for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr) continue;
            if (ifa->ifa_name != interface) continue;

            ss << "Interface: " << ifa->ifa_name << "\n";
            ss << "  Flags: " << ifa->ifa_flags << "\n";

            char ip[INET6_ADDRSTRLEN];
            if (ifa->ifa_addr->sa_family == AF_INET) {
                struct sockaddr_in* sa = (struct sockaddr_in*)ifa->ifa_addr;
                inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
                ss << "  IPv4: " << ip << "\n";
            } else if (ifa->ifa_addr->sa_family == AF_INET6) {
                struct sockaddr_in6* sa = (struct sockaddr_in6*)ifa->ifa_addr;
                inet_ntop(AF_INET6, &sa->sin6_addr, ip, sizeof(ip));
                ss << "  IPv6: " << ip << "\n";
            }

            if (ifa->ifa_netmask) {
                if (ifa->ifa_netmask->sa_family == AF_INET) {
                    struct sockaddr_in* sa = (struct sockaddr_in*)ifa->ifa_netmask;
                    inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof(ip));
                    ss << "  Netmask: " << ip << "\n";
                }
            }
        }

        freeifaddrs(ifaddr);
        return Result<std::string>(ss.str());
    }

    Result<void> setInterfaceUp(const std::string& interface) {
        if (!validInterfaceName(interface))
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid or unavailable network interface"));
        return runNetworkCommand({"ip", "link", "set", "dev", interface, "up"});
    }

    Result<void> setInterfaceDown(const std::string& interface) {
        if (!validInterfaceName(interface))
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid or unavailable network interface"));
        return runNetworkCommand({"ip", "link", "set", "dev", interface, "down"});
    }

    Result<void> setStaticIP(const std::string& interface, const std::string& ip,
                             const std::string& netmask, const std::string& gateway) {
        if (!validInterfaceName(interface))
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid or unavailable network interface"));
        in_addr parsedIp{}, parsedGateway{}, parsedMask{};
        int prefix = -1;
        const auto prefixParse = std::from_chars(
            netmask.data(), netmask.data() + netmask.size(), prefix);
        const bool validPrefix = !netmask.empty() &&
            prefixParse.ec == std::errc{} &&
            prefixParse.ptr == netmask.data() + netmask.size() &&
            prefix >= 0 && prefix <= 32;
        int addressPrefix = -1;
        if (validPrefix) {
            addressPrefix = prefix;
        } else if (inet_pton(AF_INET, netmask.c_str(), &parsedMask) == 1) {
            const uint32_t mask = ntohl(parsedMask.s_addr);
            bool zeroSeen = false;
            bool contiguous = true;
            int prefixLength = 0;
            for (int bit = 31; bit >= 0; --bit) {
                const bool set = (mask & (uint32_t{1} << bit)) != 0;
                if (!set) zeroSeen = true;
                else if (zeroSeen) contiguous = false;
                if (set) ++prefixLength;
            }
            addressPrefix = contiguous ? prefixLength : -1;
        }
        if (inet_pton(AF_INET, ip.c_str(), &parsedIp) != 1 ||
            addressPrefix < 0 ||
            (!gateway.empty() && inet_pton(AF_INET, gateway.c_str(), &parsedGateway) != 1)) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid IPv4 address, contiguous prefix/netmask, or gateway"));
        }
        // iproute2 expects CIDR prefix notation, not a dotted netmask.
        // Keep existing addresses intact. If the subsequent route update fails,
        // remove only the address introduced by this operation.
        const std::string address = ip + "/" + std::to_string(addressPrefix);
        auto addressState = interfaceAlreadyHasAddress(interface, ip, addressPrefix);
        if (!addressState.ok()) return Result<void>(addressState.error());
        const bool addressExisted = addressState.value();
        if (!addressExisted) {
            // Add rather than replace: never overwrite an existing address
            // configuration that may use a different prefix or peer setting.
            auto configured = runNetworkCommand({"ip", "addr", "add", address, "dev", interface});
            if (!configured.ok()) return configured;
        }
        if (gateway.empty()) return Result<void>(SmithError::Ok());

        auto route = runNetworkCommand({"ip", "route", "replace", "default",
                                        "via", gateway, "dev", interface});
        if (route.ok() || addressExisted) return route;

        auto rollback = runNetworkCommand({"ip", "addr", "del", address, "dev", interface});
        if (!rollback.ok()) {
            return Result<void>(SmithError(ErrorCategory::Service, rollback.error().code(),
                "default route update failed and the newly added address could not be rolled back"));
        }
        return route;
    }

    Result<void> setDHCP(const std::string& interface) {
        if (!validInterfaceName(interface))
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid or unavailable network interface"));
        // Do not release the current lease before attempting renewal. A
        // failed one-shot acquisition then leaves the existing address and
        // route configuration in place instead of deliberately tearing it down.
        return runNetworkCommand({"dhclient", "-1", interface});
    }

    Result<std::string> getDnsServers() {
        std::string resolv = readFile("/etc/resolv.conf");
        std::stringstream ss;
        for (const auto& line : split(resolv, '\n')) {
            if (line.rfind("nameserver", 0) == 0) {
                ss << line.substr(10) << "\n";
            }
        }
        return Result<std::string>(ss.str());
    }

    Result<void> setDnsServers(const std::vector<std::string>& dnsServers) {
        if (dnsServers.empty() || dnsServers.size() > 6) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "DNS configuration requires between one and six servers"));
        }

        std::vector<std::string> validatedServers;
        for (const auto& dns : dnsServers) {
            in_addr ipv4{};
            in6_addr ipv6{};
            if (inet_pton(AF_INET, dns.c_str(), &ipv4) != 1 &&
                inet_pton(AF_INET6, dns.c_str(), &ipv6) != 1) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "invalid DNS server address: " + dns));
            }
            validatedServers.push_back(dns);
        }

        std::string contents;
        // Replace atomically in /etc. Never follow a managed symlink, and
        // never truncate the live resolver file before the replacement is ready.
        const int directoryFd = open("/etc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (directoryFd < 0) return Result<void>(SmithError::fromErrno(errno));

        struct stat original{};
        if (fstatat(directoryFd, "resolv.conf", &original, AT_SYMLINK_NOFOLLOW) != 0) {
            const int error = errno;
            close(directoryFd);
            return Result<void>(SmithError::fromErrno(error));
        }
        if (!S_ISREG(original.st_mode) || original.st_nlink != 1) {
            close(directoryFd);
            return Result<void>(SmithError(ErrorCategory::Permission, 0,
                "/etc/resolv.conf is managed, linked, or not a regular file; refusing replacement"));
        }
        constexpr std::size_t maximumResolverConfigSize = 64 * 1024;
        if (original.st_size < 0 ||
            static_cast<uint64_t>(original.st_size) > maximumResolverConfigSize) {
            close(directoryFd);
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, EFBIG,
                "resolver configuration exceeds the 64 KiB safety limit"));
        }

        const int sourceFd = openat(directoryFd, "resolv.conf",
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (sourceFd < 0) {
            const int error = errno;
            close(directoryFd);
            return Result<void>(SmithError::fromErrno(error));
        }
        struct stat opened{};
        if (fstat(sourceFd, &opened) != 0) {
            const int error = errno;
            close(sourceFd);
            close(directoryFd);
            return Result<void>(SmithError::fromErrno(error));
        }
        if (opened.st_dev != original.st_dev || opened.st_ino != original.st_ino ||
            !S_ISREG(opened.st_mode)) {
            close(sourceFd);
            close(directoryFd);
            return Result<void>(SmithError::fromErrno(ESTALE));
        }
        std::string previous;
        char resolverBuffer[4096];
        while (true) {
            const ssize_t count = read(sourceFd, resolverBuffer, sizeof(resolverBuffer));
            if (count == 0) break;
            if (count < 0) {
                if (errno == EINTR) continue;
                const int error = errno;
                close(sourceFd);
                close(directoryFd);
                return Result<void>(SmithError::fromErrno(error));
            }
            if (previous.size() + static_cast<std::size_t>(count) >
                maximumResolverConfigSize) {
                close(sourceFd);
                close(directoryFd);
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, EFBIG,
                    "resolver configuration grew beyond the 64 KiB safety limit"));
            }
            previous.append(resolverBuffer, static_cast<std::size_t>(count));
        }
        close(sourceFd);

        // Keep search domains, options and comments intact; replace only
        // nameserver directives so a DNS change does not break split DNS.
        std::istringstream previousLines(previous);
        std::string resolverLine;
        while (std::getline(previousLines, resolverLine)) {
            const auto first = resolverLine.find_first_not_of(" \\t");
            if (first != std::string::npos &&
                resolverLine.compare(first, 10, "nameserver") == 0 &&
                (first + 10 == resolverLine.size() ||
                 resolverLine[first + 10] == ' ' || resolverLine[first + 10] == '\t')) {
                continue;
            }
            contents += resolverLine + "\\n";
        }
        for (const auto& dns : validatedServers)
            contents += "nameserver " + dns + "\\n";

        static std::atomic<uint64_t> temporaryCounter{0};
        const std::string temporaryName = ".smithos-resolv-" +
            std::to_string(getpid()) + "-" + std::to_string(++temporaryCounter);
        const int temporaryFd = openat(directoryFd, temporaryName.c_str(),
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (temporaryFd < 0) {
            const int error = errno;
            close(directoryFd);
            return Result<void>(SmithError::fromErrno(error));
        }

        bool keepTemporary = true;
        const auto fail = [&](int error) {
            close(temporaryFd);
            if (keepTemporary) unlinkat(directoryFd, temporaryName.c_str(), 0);
            close(directoryFd);
            return Result<void>(SmithError::fromErrno(error));
        };

        if (fchown(temporaryFd, original.st_uid, original.st_gid) != 0)
            return fail(errno);
        if (fchmod(temporaryFd, original.st_mode & 07777) != 0)
            return fail(errno);

        size_t written = 0;
        while (written < contents.size()) {
            const ssize_t count = write(temporaryFd, contents.data() + written,
                                        contents.size() - written);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return fail(count < 0 ? errno : EIO);
            written += static_cast<size_t>(count);
        }
        if (fsync(temporaryFd) != 0) return fail(errno);
        if (close(temporaryFd) != 0) {
            const int error = errno;
            unlinkat(directoryFd, temporaryName.c_str(), 0);
            close(directoryFd);
            return Result<void>(SmithError::fromErrno(error));
        }

        // Re-check the destination immediately before rename to reduce the
        // chance of replacing a file that changed while contents were written.
        struct stat current{};
        const int statResult = fstatat(directoryFd, "resolv.conf", &current, AT_SYMLINK_NOFOLLOW);
        if (statResult != 0) {
            const int error = errno;
            unlinkat(directoryFd, temporaryName.c_str(), 0);
            close(directoryFd);
            return Result<void>(SmithError::fromErrno(error));
        }
        if (current.st_dev != original.st_dev || current.st_ino != original.st_ino ||
            !S_ISREG(current.st_mode) || current.st_nlink != 1) {
            unlinkat(directoryFd, temporaryName.c_str(), 0);
            close(directoryFd);
            return Result<void>(SmithError(ErrorCategory::Permission, ESTALE,
                "resolver configuration changed during update; refusing replacement"));
        }

        if (renameat(directoryFd, temporaryName.c_str(), directoryFd, "resolv.conf") != 0) {
            const int error = errno;
            unlinkat(directoryFd, temporaryName.c_str(), 0);
            close(directoryFd);
            return Result<void>(SmithError::fromErrno(error));
        }
        keepTemporary = false;
        const int syncResult = fsync(directoryFd);
        const int syncError = errno;
        close(directoryFd);
        if (syncResult != 0) return Result<void>(SmithError::fromErrno(syncError));
        return Result<void>(SmithError::Ok());
    }

    Result<std::string> getConnectionInfo(const std::string& interface) {
        // Interface names become path components under sysfs; reject anything
        // that is not a currently existing kernel interface before building paths.
        if (!validInterfaceName(interface)) {
            return Result<std::string>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid or unavailable network interface"));
        }
        std::string rxPath = "/sys/class/net/" + interface + "/statistics/rx_bytes";
        std::string txPath = "/sys/class/net/" + interface + "/statistics/tx_bytes";
        std::string rxStr = readFile(rxPath);
        std::string txStr = readFile(txPath);
        uint64_t rx = 0;
        uint64_t tx = 0;
        // A malformed or unavailable sysfs counter is represented as zero;
        // parsing must never throw through the manager API.
        (void)parseByteCounter(rxStr, rx);
        (void)parseByteCounter(txStr, tx);

        std::string carrierPath = "/sys/class/net/" + interface + "/carrier";
        std::string carrierStr = readFile(carrierPath);
        bool carrier = !carrierStr.empty() && carrierStr[0] == '1';

        std::stringstream ss;
        ss << "Interface: " << interface << "\n";
        ss << "  Carrier: " << (carrier ? "up" : "down") << "\n";
        ss << "  RX bytes: " << rx << "\n";
        ss << "  TX bytes: " << tx << "\n";
        return Result<std::string>(ss.str());
    }
};

NetworkManager::NetworkManager()
    : ManagerService("network", "org.smithos.NetworkManager", "/org/smithos/NetworkManager"),
      impl_(std::make_unique<NetworkCapabilityImpl>()) {}

Result<void> NetworkManager::registerSecurityOperations() {
    if (!securityRuntime()) {
        return Result<void>(SmithError(ErrorCategory::Service, 0,
            "network manager has no shared security runtime"));
    }

    auto registerStringOperation = [this](
        const std::string& operation,
        std::function<Result<void>(const std::string&)> action) {
        return securityRuntime()->registerApprovedOperation(operation,
            [action = std::move(action)](
                const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
                if (args.size() != 1 || !std::holds_alternative<std::string>(args[0])) {
                    return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                        "network operation expects one string argument"));
                }
                return action(std::get<std::string>(args[0]));
            });
    };

    auto registered = registerStringOperation("network.interface.up",
        [this](const std::string& name) { return executeApprovedMutation("network.interface.up", [&] { return setInterfaceUp(name); }); });
    if (!registered.ok()) return registered;
    registered = registerStringOperation("network.interface.down",
        [this](const std::string& name) { return executeApprovedMutation("network.interface.down", [&] { return setInterfaceDown(name); }); });
    if (!registered.ok()) return registered;
    registered = registerStringOperation("network.dhcp",
        [this](const std::string& name) { return executeApprovedMutation("network.dhcp", [&] { return setDHCP(name); }); });
    if (!registered.ok()) return registered;

    registered = securityRuntime()->registerApprovedOperation(
        "network.static_ip",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 4 ||
                !std::holds_alternative<std::string>(args[0]) ||
                !std::holds_alternative<std::string>(args[1]) ||
                !std::holds_alternative<std::string>(args[2]) ||
                !std::holds_alternative<std::string>(args[3])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "network.static_ip expects interface, address, netmask and gateway"));
            }
            return executeApprovedMutation("network.static_ip", [&] { return setStaticIP(std::get<std::string>(args[0]), std::get<std::string>(args[1]), std::get<std::string>(args[2]), std::get<std::string>(args[3])); });
        });
    if (!registered.ok()) return registered;

    return securityRuntime()->registerApprovedOperation(
        "network.dns",
        [this](const std::vector<smithos::ipc::DBusValue>& args) -> Result<void> {
            if (args.size() != 1 ||
                !std::holds_alternative<std::vector<std::string>>(args[0])) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "network.dns expects one string-array argument"));
            }
            return executeApprovedMutation("network.dns", [&] { return setDnsServers(std::get<std::vector<std::string>>(args[0])); });
        });
}

Result<void> NetworkManager::registerMethods() {
    std::vector<DBusMethodInfo> methods = {
        {"ListInterfaces", "", "as",
         [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
             return listInterfaces();
         }},
        {"GetInterfaceInfo", "s", "s",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "GetInterfaceInfo expects one interface name"));
             auto res = getInterfaceInfo(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
         {"SetInterfaceUp", "s", "",
          [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
              if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "SetInterfaceUp expects one interface name"));
              auto res = setInterfaceUp(args[0]);
              if (!res.ok()) return Result<std::vector<std::string>>(res.error());
              return Result<std::vector<std::string>>(std::vector<std::string>{});
          }},
         {"SetInterfaceDown", "s", "",
          [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
              if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "SetInterfaceDown expects one interface name"));
              auto res = setInterfaceDown(args[0]);
              if (!res.ok()) return Result<std::vector<std::string>>(res.error());
              return Result<std::vector<std::string>>(std::vector<std::string>{});
          }},
         {"SetStaticIP", "ssss", "",
          [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
              if (args.size() != 4) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "SetStaticIP expects four arguments"));
              auto res = setStaticIP(args[0], args[1], args[2], args[3]);
              if (!res.ok()) return Result<std::vector<std::string>>(res.error());
              return Result<std::vector<std::string>>(std::vector<std::string>{});
          }},
         {"SetDHCP", "s", "",
          [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
              if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "SetDHCP expects one interface name"));
              auto res = setDHCP(args[0]);
              if (!res.ok()) return Result<std::vector<std::string>>(res.error());
              return Result<std::vector<std::string>>(std::vector<std::string>{});
          }},
         {"GetDnsServers", "", "s",
          [this](const std::vector<std::string>&) -> Result<std::vector<std::string>> {
              auto res = getDnsServers();
              if (!res.ok()) return Result<std::vector<std::string>>(res.error());
              return Result<std::vector<std::string>>({res.value()});
          }},
         {"SetDnsServers", "as", "",
          [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
              std::vector<std::string> dns(args.begin(), args.end());
              auto res = setDnsServers(dns);
              if (!res.ok()) return Result<std::vector<std::string>>(res.error());
              return Result<std::vector<std::string>>(std::vector<std::string>{});
          }},
        {"GetConnectionInfo", "s", "s",
         [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
             if (args.size() != 1) return Result<std::vector<std::string>>(SmithError(ErrorCategory::InvalidArgument, EINVAL, "GetConnectionInfo expects one interface name"));
             auto res = getConnectionInfo(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
    };

    std::vector<DBusSignalInfo> signals = {
        {"InterfaceAdded", "s"},
        {"InterfaceRemoved", "s"},
        {"InterfaceChanged", "s"},
        {"ConnectionStateChanged", "ss"},
    };

    return dbus().registerObject(dbusPath(), dbusInterface(), methods, signals);
}

Result<void> NetworkManager::unregisterMethods() {
    return dbus().unregisterObject(dbusPath());
}

Result<std::vector<std::string>> NetworkManager::listInterfaces() {
    return impl_->listInterfaces();
}

Result<std::string> NetworkManager::getInterfaceInfo(const std::string& interface) {
    return impl_->getInterfaceInfo(interface);
}

Result<void> NetworkManager::setInterfaceUp(const std::string& interface) {
    if (!isApprovedMutation("network.interface.up")) return Result<void>(directMutationDenied("network.interface.up"));
    return impl_->setInterfaceUp(interface);
}

Result<void> NetworkManager::setInterfaceDown(const std::string& interface) {
    if (!isApprovedMutation("network.interface.down")) return Result<void>(directMutationDenied("network.interface.down"));
    return impl_->setInterfaceDown(interface);
}

Result<void> NetworkManager::setStaticIP(const std::string& interface, const std::string& ip, const std::string& netmask, const std::string& gateway) {
    if (!isApprovedMutation("network.static_ip")) return Result<void>(directMutationDenied("network.static_ip"));
    return impl_->setStaticIP(interface, ip, netmask, gateway);
}

Result<void> NetworkManager::setDHCP(const std::string& interface) {
    if (!isApprovedMutation("network.dhcp")) return Result<void>(directMutationDenied("network.dhcp"));
    return impl_->setDHCP(interface);
}

Result<std::string> NetworkManager::getDnsServers() {
    return impl_->getDnsServers();
}

Result<void> NetworkManager::setDnsServers(const std::vector<std::string>& dnsServers) {
    if (!isApprovedMutation("network.dns")) return Result<void>(directMutationDenied("network.dns"));
    return impl_->setDnsServers(dnsServers);
}

Result<std::string> NetworkManager::getConnectionInfo(const std::string& interface) {
    return impl_->getConnectionInfo(interface);
}

NetworkManager::~NetworkManager() = default;

}
