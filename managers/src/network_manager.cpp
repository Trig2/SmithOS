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
#include <vector>
#include <string>
#include <filesystem>
#include <cstring>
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
    std::ifstream file(path);
    if (!file) return "";
    std::stringstream buffer;
    buffer << file.rdbuf();
    return buffer.str();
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
    const pid_t pid = fork();
    if (pid < 0) return Result<void>(SmithError::fromErrno(errno));
    if (pid == 0) {
        std::vector<char*> argv;
        argv.reserve(arguments.size() + 1);
        for (const auto& argument : arguments)
            argv.push_back(const_cast<char*>(argument.c_str()));
        argv.push_back(nullptr);
        const std::string executable = arguments.front() == "ip"
            ? "/usr/sbin/ip" : "/usr/sbin/dhclient";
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

static bool validInterfaceName(const std::string& name) {
    return !name.empty() && name.size() < IFNAMSIZ &&
           name.find('/') == std::string::npos && if_nametoindex(name.c_str()) != 0;
}

class NetworkManager::NetworkCapabilityImpl {
public:
    Result<std::vector<std::string>> listInterfaces() {
        std::vector<std::string> result;

        struct ifaddrs* ifaddr;
        if (getifaddrs(&ifaddr) != 0) {
            return Result<std::vector<std::string>>(SmithError::fromErrno(errno));
        }

        for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr) continue;
            if (ifa->ifa_addr->sa_family != AF_INET && ifa->ifa_addr->sa_family != AF_INET6) continue;

            result.push_back(ifa->ifa_name);
        }

        freeifaddrs(ifaddr);
        return Result<std::vector<std::string>>(std::move(result));
    }

    Result<std::string> getInterfaceInfo(const std::string& interface) {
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
        const bool validNetmask = validPrefix ||
            inet_pton(AF_INET, netmask.c_str(), &parsedMask) == 1;
        if (inet_pton(AF_INET, ip.c_str(), &parsedIp) != 1 ||
            !validNetmask ||
            (!gateway.empty() && inet_pton(AF_INET, gateway.c_str(), &parsedGateway) != 1)) {
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid IPv4 address, prefix/netmask, or gateway"));
        }
        std::string address = ip + "/" + netmask;
        auto configured = runNetworkCommand({"ip", "addr", "replace", address, "dev", interface});
        if (!configured.ok()) return configured;
        if (!gateway.empty())
            return runNetworkCommand({"ip", "route", "replace", "default", "via", gateway, "dev", interface});
        return Result<void>(SmithError::Ok());
    }

    Result<void> setDHCP(const std::string& interface) {
        if (!validInterfaceName(interface))
            return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                "invalid or unavailable network interface"));
        auto release = runNetworkCommand({"dhclient", "-r", interface});
        if (!release.ok()) return release;
        return runNetworkCommand({"dhclient", interface});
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

        std::string contents;
        for (const auto& dns : dnsServers) {
            in_addr ipv4{};
            in6_addr ipv6{};
            if (inet_pton(AF_INET, dns.c_str(), &ipv4) != 1 &&
                inet_pton(AF_INET6, dns.c_str(), &ipv6) != 1) {
                return Result<void>(SmithError(ErrorCategory::InvalidArgument, 0,
                    "invalid DNS server address: " + dns));
            }
            contents += "nameserver " + dns + "\n";
        }

        // resolv.conf is commonly managed through a symlink by NetworkManager
        // or systemd-resolved. Never follow or replace such a link: doing so
        // could silently disable the system's resolver integration.
        const int fd = open("/etc/resolv.conf", O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) return Result<void>(SmithError::fromErrno(errno));
        struct stat metadata{};
        if (fstat(fd, &metadata) != 0) {
            const int error = errno;
            close(fd);
            return Result<void>(SmithError::fromErrno(error));
        }
        if (!S_ISREG(metadata.st_mode)) {
            close(fd);
            return Result<void>(SmithError(ErrorCategory::Permission, 0,
                "/etc/resolv.conf is not a regular file; refusing to modify managed resolver configuration"));
        }
        if (ftruncate(fd, 0) != 0) {
            const int error = errno;
            close(fd);
            return Result<void>(SmithError::fromErrno(error));
        }

        size_t written = 0;
        while (written < contents.size()) {
            const ssize_t count = write(fd, contents.data() + written, contents.size() - written);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) {
                const int error = count < 0 ? errno : EIO;
                close(fd);
                return Result<void>(SmithError::fromErrno(error));
            }
            written += static_cast<size_t>(count);
        }
        if (fsync(fd) != 0) {
            const int error = errno;
            close(fd);
            return Result<void>(SmithError::fromErrno(error));
        }
        if (close(fd) != 0) return Result<void>(SmithError::fromErrno(errno));
        return Result<void>(SmithError::Ok());
    }

    Result<std::string> getConnectionInfo(const std::string& interface) {
        std::string rxPath = "/sys/class/net/" + interface + "/statistics/rx_bytes";
        std::string txPath = "/sys/class/net/" + interface + "/statistics/tx_bytes";
        std::string rxStr = readFile(rxPath);
        std::string txStr = readFile(txPath);
        uint64_t rx = rxStr.empty() ? 0 : std::stoull(rxStr);
        uint64_t tx = txStr.empty() ? 0 : std::stoull(txStr);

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
             auto res = getInterfaceInfo(args[0]);
             if (!res.ok()) return Result<std::vector<std::string>>(res.error());
             return Result<std::vector<std::string>>({res.value()});
         }},
         {"SetInterfaceUp", "s", "",
          [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
              auto res = setInterfaceUp(args[0]);
              if (!res.ok()) return Result<std::vector<std::string>>(res.error());
              return Result<std::vector<std::string>>(std::vector<std::string>{});
          }},
         {"SetInterfaceDown", "s", "",
          [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
              auto res = setInterfaceDown(args[0]);
              if (!res.ok()) return Result<std::vector<std::string>>(res.error());
              return Result<std::vector<std::string>>(std::vector<std::string>{});
          }},
         {"SetStaticIP", "ssss", "",
          [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
              auto res = setStaticIP(args[0], args[1], args[2], args[3]);
              if (!res.ok()) return Result<std::vector<std::string>>(res.error());
              return Result<std::vector<std::string>>(std::vector<std::string>{});
          }},
         {"SetDHCP", "s", "",
          [this](const std::vector<std::string>& args) -> Result<std::vector<std::string>> {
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
