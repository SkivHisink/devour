#include "agent/linux/LinuxTrafficJournal.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/inet_diag.h>
#include <linux/netfilter/nfnetlink_log.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <net/if.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstring>

namespace devour::agent {
namespace {

class Fd {
public:
    explicit Fd(const int fd = -1) noexcept : fd_(fd) {}
    ~Fd() { reset(); }
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    int get() const noexcept { return fd_; }
    void reset(const int fd = -1) noexcept
    {
        if (fd_ != -1) ::close(fd_);
        fd_ = fd;
    }
private:
    int fd_;
};

int netlinkSocket(const int protocol) noexcept
{
    const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, protocol);
    if (fd < 0) return -1;
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0) return fd;
    const int error = errno;
    ::close(fd);
    errno = error;
    return -1;
}

bool sendToKernel(const int fd, const void* data, const std::size_t size) noexcept
{
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    return sendto(fd, data, size, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) ==
        static_cast<ssize_t>(size);
}

LinuxJournalRead receiveFromKernel(const int fd, const std::span<std::uint8_t> bytes) noexcept
{
    sockaddr_nl peer{};
    iovec iov{bytes.data(), bytes.size()};
    msghdr message{};
    message.msg_name = &peer;
    message.msg_namelen = sizeof(peer);
    message.msg_iov = &iov;
    message.msg_iovlen = 1U;
    const auto count = recvmsg(fd, &message, MSG_DONTWAIT);
    if (count < 0) {
        const int error = errno;
        if (error == EAGAIN || error == EINTR) return {};
        if (error == ENOBUFS) return {.loss = true};
        return {.error = error};
    }
    if ((message.msg_flags & MSG_TRUNC) || message.msg_namelen != sizeof(peer) ||
        peer.nl_family != AF_NETLINK || peer.nl_pid != 0U || peer.nl_groups != 0U) return {.loss = true};
    return {.bytes = static_cast<std::size_t>(count)};
}

int waitReadable(const int fd, const int milliseconds) noexcept
{
    pollfd reader{fd, POLLIN, 0};
    const int ready = poll(&reader, 1U, milliseconds);
    if (ready < 0) return errno;
    if (ready == 0) return ETIMEDOUT;
    return 0;
}

struct NflogConfig {
    nlmsghdr message{};
    nfgenmsg group{};
    std::array<std::uint8_t, 48U> attrs{};

    template<class T>
    void add(const std::uint16_t type, const T& value) noexcept
    {
        const auto length = static_cast<std::uint16_t>(NLA_HDRLEN + sizeof(value));
        const nlattr attr{length, type};
        auto* start = attrs.data() + (message.nlmsg_len - NLMSG_LENGTH(sizeof(group)));
        std::memcpy(start, &attr, sizeof(attr));
        std::memcpy(start + NLA_HDRLEN, &value, sizeof(value));
        message.nlmsg_len += NLA_ALIGN(length);
    }
};
static_assert(offsetof(NflogConfig, attrs) == NLMSG_LENGTH(sizeof(nfgenmsg)));

int bindNflog(const int fd, const std::uint16_t group, const std::uint32_t snaplen) noexcept
{
    NflogConfig request;
    request.message.nlmsg_len = NLMSG_LENGTH(sizeof(request.group));
    request.message.nlmsg_type = (NFNL_SUBSYS_ULOG << 8U) | NFULNL_MSG_CONFIG;
    request.message.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    request.message.nlmsg_seq = group;
    request.group.res_id = htons(group);
    request.add(NFULA_CFG_CMD, nfulnl_msg_config_cmd{NFULNL_CFG_CMD_BIND});
    request.add(NFULA_CFG_MODE, nfulnl_msg_config_mode{htonl(snaplen), NFULNL_COPY_PACKET, 0U});
    request.add(NFULA_CFG_FLAGS, htons(NFULNL_CFG_F_SEQ));
    request.add(NFULA_CFG_TIMEOUT, htonl(5U)); // Centiseconds.
    if (!sendToKernel(fd, &request, request.message.nlmsg_len)) return errno ? errno : EIO;
    if (const auto error = waitReadable(fd, 200); error != 0) return error;
    std::array<std::uint8_t, 512U> storage{};
    const auto reply = receiveFromKernel(fd, storage);
    if (reply.error) return reply.error;
    if (reply.bytes < NLMSG_LENGTH(sizeof(nlmsgerr))) return EPROTO;
    nlmsghdr header{};
    nlmsgerr ack{};
    std::memcpy(&header, storage.data(), sizeof(header));
    std::memcpy(&ack, storage.data() + NLMSG_HDRLEN, sizeof(ack));
    if (header.nlmsg_type != NLMSG_ERROR || header.nlmsg_seq != group ||
        header.nlmsg_len < NLMSG_LENGTH(sizeof(ack)) || header.nlmsg_len > reply.bytes || ack.error > 0)
        return EPROTO;
    return -ack.error;
}

class NflogSource final : public ILinuxJournalSource {
public:
    int open() noexcept override
    {
        fd_.reset(netlinkSocket(NETLINK_NETFILTER));
        if (fd_.get() < 0) return errno;
        const int receiveBytes = 256 * 1024;
        if (setsockopt(fd_.get(), SOL_SOCKET, SO_RCVBUF, &receiveBytes, sizeof(receiveBytes)) < 0) {
            const int error = errno;
            close();
            return error;
        }
        int error = bindNflog(fd_.get(), LinuxJournalFlowGroup, LinuxJournalFlowSnaplen);
        if (error == 0) error = bindNflog(fd_.get(), LinuxJournalDnsGroup, LinuxJournalDnsSnaplen);
        if (error != 0) close();
        return error;
    }

    LinuxJournalRead read(const std::span<std::uint8_t> bytes) noexcept override
    {
        return receiveFromKernel(fd_.get(), bytes);
    }

    void close() noexcept override { fd_.reset(); }

private:
    Fd fd_;
};

bool matchesAddress(const __be32* actual, const __be32* expected, const std::size_t size, const bool wildcard)
{
    const std::array<std::uint8_t, 16U> zero{};
    return std::memcmp(actual, expected, size) == 0 ||
        (wildcard && std::memcmp(actual, zero.data(), size) == 0);
}

std::uint32_t socketInode(const LinuxJournalPacket& packet, const bool mapped = false)
{
    struct {
        nlmsghdr header;
        inet_diag_req_v2 query;
    } request{};
    const bool ipv6 = packet.source.family == WireGuardAddressFamily::Ipv6 || mapped;
    const auto addressBytes = ipv6 ? 16U : 4U;
    request.header.nlmsg_len = sizeof(request);
    request.header.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    request.header.nlmsg_flags = NLM_F_REQUEST;
    request.header.nlmsg_seq = 1U;
    auto& query = request.query;
    query.sdiag_family = ipv6 ? AF_INET6 : AF_INET;
    query.sdiag_protocol = packet.tcp ? IPPROTO_TCP : IPPROTO_UDP;
    query.idiag_states = ~0U;
    query.id.idiag_sport = htons(packet.sourcePort);
    query.id.idiag_dport = htons(packet.destinationPort);
    query.id.idiag_if = packet.outputIndex;
    query.id.idiag_cookie[0] = INET_DIAG_NOCOOKIE;
    query.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;
    if (mapped) {
        query.id.idiag_src[2] = htonl(0xffffU);
        query.id.idiag_dst[2] = htonl(0xffffU);
        std::memcpy(&query.id.idiag_src[3], packet.source.bytes.data(), 4U);
        std::memcpy(&query.id.idiag_dst[3], packet.destination.bytes.data(), 4U);
    } else {
        std::memcpy(query.id.idiag_src, packet.source.bytes.data(), addressBytes);
        std::memcpy(query.id.idiag_dst, packet.destination.bytes.data(), addressBytes);
    }
    const auto expected = query.id;
    if (!packet.tcp) {
        // udp_diag's exact lookup interprets the two endpoints in reverse.
        // Its response still describes the socket in local/remote order.
        std::swap(query.id.idiag_sport, query.id.idiag_dport);
        std::swap(query.id.idiag_src, query.id.idiag_dst);
    }
    const Fd fd(netlinkSocket(NETLINK_SOCK_DIAG));
    if (fd.get() < 0 || !sendToKernel(fd.get(), &request, sizeof(request)) || waitReadable(fd.get(), 10) != 0)
        return 0U;
    std::array<std::uint8_t, 4096U> reply{};
    const auto received = receiveFromKernel(fd.get(), reply);
    if (received.bytes < NLMSG_LENGTH(sizeof(inet_diag_msg))) return 0U;
    nlmsghdr header{};
    inet_diag_msg socket{};
    std::memcpy(&header, reply.data(), sizeof(header));
    std::memcpy(&socket, reply.data() + NLMSG_HDRLEN, sizeof(socket));
    if (header.nlmsg_type != SOCK_DIAG_BY_FAMILY || header.nlmsg_seq != 1U ||
        header.nlmsg_len < NLMSG_LENGTH(sizeof(socket)) || header.nlmsg_len > received.bytes ||
        socket.idiag_family != query.sdiag_family || socket.idiag_uid != *packet.uid ||
        socket.id.idiag_sport != expected.idiag_sport ||
        (socket.id.idiag_dport != expected.idiag_dport && (packet.tcp || socket.id.idiag_dport != 0U)) ||
        !matchesAddress(socket.id.idiag_src, expected.idiag_src, addressBytes, !packet.tcp) ||
        !matchesAddress(socket.id.idiag_dst, expected.idiag_dst, addressBytes, !packet.tcp))
        return 0U;
    return socket.idiag_inode;
}

template<class Number>
Number readNumber(const std::string_view text) noexcept
{
    Number number{};
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), number);
    return error == std::errc{} && end == text.data() + text.size() ? number : 0U;
}

std::string readFile(const std::string& path, const std::size_t maximum)
{
    const Fd file(::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (file.get() < 0) return {};
    std::string text;
    std::array<char, 4096U> data;
    while (text.size() < maximum) {
        const auto count = ::read(file.get(), data.data(), std::min(data.size(), maximum - text.size()));
        if (count <= 0) break;
        text.append(data.data(), static_cast<std::size_t>(count));
    }
    return text;
}

std::string procPath(const std::uint32_t pid) { return "/proc/" + std::to_string(pid); }

std::uint64_t startTime(const std::string& directory)
{
    const auto stat = readFile(directory + "/stat", 4096U);
    const auto closing = stat.rfind(')');
    if (closing == std::string::npos || stat.size() <= closing + 2U) return 0U;
    auto fields = std::string_view(stat).substr(closing + 2U);
    // The process comm can contain whitespace and parentheses. Counting from
    // after its closing parenthesis makes the state field number 3.
    for (unsigned field = 3U; field < 22U; ++field) {
        const auto separator = fields.find(' ');
        if (separator == std::string_view::npos) return 0U;
        fields.remove_prefix(separator + 1U);
    }
    return readNumber<std::uint64_t>(fields.substr(0U, fields.find(' ')));
}

struct CloseDir {
    void operator()(DIR* dir) const noexcept { closedir(dir); }
};
using Directory = std::unique_ptr<DIR, CloseDir>;

LinuxJournalSocketOwner findInProcess(const std::uint32_t pid, const std::string_view socketLink,
    const std::uint32_t uid, unsigned& remaining)
{
    const auto path = procPath(pid);
    struct stat info{};
    if (::stat(path.c_str(), &info) != 0 || info.st_uid != uid) return {};
    const auto before = startTime(path);
    if (!before) return {};
    const Directory fds(opendir((path + "/fd").c_str()));
    if (!fds) return {};
    for (unsigned inspected = 0; inspected < 64U && remaining != 0U; ++inspected, --remaining) {
        const auto* item = readdir(fds.get());
        if (!item) break;
        if (item->d_name[0] == '.') continue;
        std::array<char, 64U> target{};
        const auto size = readlinkat(dirfd(fds.get()), item->d_name, target.data(), target.size());
        if (size == static_cast<ssize_t>(socketLink.size()) &&
            std::string_view(target.data(), socketLink.size()) == socketLink && startTime(path) == before) {
            return {pid, before};
        }
    }
    return {};
}

class ProcApps final : public ILinuxJournalApps {
public:
    LinuxJournalSocketOwner socketOwner(const LinuxJournalPacket& packet, const LinuxJournalSession& session) override
    {
        if (!packet.uid) return {};
        auto inode = socketInode(packet);
        if (inode == 0U && packet.source.family == WireGuardAddressFamily::Ipv4)
            inode = socketInode(packet, true);
        if (inode == 0U) return {};
        const auto target = "socket:[" + std::to_string(inode) + "]";
        unsigned remaining = 256U;
        const auto engine = session.underlay ? session.underlay->enginePid : 0U;
        if (*packet.uid == session.agentUid) {
            for (const auto pid : {engine, session.agentPid}) {
                if (pid == 0U) continue;
                if (const auto candidate = findInProcess(pid, target, *packet.uid, remaining); candidate.pid)
                    return candidate;
            }
        }
        if (!procs_) procs_.reset(opendir("/proc"));
        if (!procs_) return {};
        for (unsigned inspected = 0; inspected < 128U && remaining != 0U; ++inspected) {
            const auto* item = readdir(procs_.get());
            if (!item) {
                procs_.reset();
                break;
            }
            const auto pid = readNumber<std::uint32_t>(item->d_name);
            if (pid == 0U || pid == engine || pid == session.agentPid) continue;
            if (const auto candidate = findInProcess(pid, target, *packet.uid, remaining); candidate.pid)
                return candidate;
        }
        return {};
    }

    std::optional<LinuxJournalProcess> process(const std::uint32_t pid, const std::uint64_t cachedStart) override
    {
        const auto path = procPath(pid);
        const auto start = startTime(path);
        if (!start) return std::nullopt;
        if (start == cachedStart) return LinuxJournalProcess{start, {}};
        std::array<char, 4096U> target{};
        const auto size = readlink((path + "/exe").c_str(), target.data(), target.size());
        if (size <= 0 || static_cast<std::size_t>(size) == target.size()) return std::nullopt;
        auto image = std::string_view(target.data(), static_cast<std::size_t>(size));
        image.remove_prefix(image.find_last_of('/') + 1U);
        if (image.ends_with(" (deleted)")) image.remove_suffix(10U);
        if (startTime(path) != start) return std::nullopt;
        return LinuxJournalProcess{start, std::string(image)};
    }

    std::string user(const std::uint32_t uid) override
    {
        // Local account names only. Running arbitrary NSS backends could
        // block the worker or initiate network requests for captured flows.
        const auto passwd = readFile("/etc/passwd", 64U * 1024U);
        auto records = std::string_view(passwd);
        const auto uidText = std::to_string(uid);
        for (auto newline = records.find('\n'); newline != std::string_view::npos;
             newline = records.find('\n')) {
            const auto row = records.substr(0U, newline);
            records.remove_prefix(newline + 1U);
            const auto nameEnd = row.find(':');
            if (nameEnd == std::string_view::npos) continue;
            const auto passwordEnd = row.find(':', nameEnd + 1U);
            if (passwordEnd == std::string_view::npos) continue;
            const auto uidEnd = row.find(':', passwordEnd + 1U);
            if (uidEnd != std::string_view::npos && row.substr(passwordEnd + 1U, uidEnd - passwordEnd - 1U) == uidText)
                return std::string(row.substr(0U, std::min(nameEnd, MaximumTrafficJournalFieldBytes)));
        }
        return {};
    }

    void reset() noexcept override { procs_.reset(); }

private:
    Directory procs_;
};

} // namespace

std::unique_ptr<LinuxJournalObserver> makeLinuxJournalObserver(TrafficJournal& journal)
{
    return std::make_unique<LinuxJournalObserver>(journal, configureLinuxJournalNft,
        std::make_unique<NflogSource>(), std::make_unique<ProcApps>());
}

std::optional<LinuxJournalSession> makeLinuxJournalSession(const ProtocolEngineKind engine,
    const std::uint64_t generation, const std::uint32_t tunnelIndex,
    std::optional<LinuxJournalUnderlay> underlay) noexcept
{
    std::array<char, IF_NAMESIZE> name{};
    const auto usableIndex = tunnelIndex && if_indextoname(tunnelIndex, name.data()) ? tunnelIndex : 0U;
    return LinuxJournalSession{engine, generation, usableIndex, if_nametoindex("lo"),
        static_cast<std::uint32_t>(getpid()), static_cast<std::uint32_t>(geteuid()), std::move(underlay)};
}

} // namespace devour::agent
