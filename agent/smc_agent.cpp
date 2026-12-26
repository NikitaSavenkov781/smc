#include "smc.hpp"

#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#ifdef _WIN32
    #ifndef _WIN32_WINNT
        #define _WIN32_WINNT 0x0602
    #endif
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <windows.h>
#else
    #include <arpa/inet.h>
    #include <dirent.h>
    #include <netinet/in.h>
    #include <sys/socket.h>
    #include <unistd.h>
#endif

namespace
{

constexpr int kDefaultPort = 8787;

std::string json_escape(const std::string& value)
{
    std::string out;
    out.reserve(value.size());
    for (unsigned char c : value)
    {
        switch (c)
        {
        case '\\': out += "\\\\"; break;
        case '"': out += "\\\""; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20)
            {
                const char* hex = "0123456789abcdef";
                out += "\\u00";
                out += hex[c >> 4];
                out += hex[c & 0x0f];
            }
            else
            {
                out += static_cast<char>(c);
            }
        }
    }
    return out;
}

std::string hex_u64(uint64_t value)
{
    std::ostringstream out;
    out << "0x" << std::hex << value;
    return out.str();
}

std::string url_decode(const std::string& value)
{
    std::string out;
    for (size_t i = 0; i < value.size(); ++i)
    {
        if (value[i] == '%' && i + 2 < value.size())
        {
            const std::string hex = value.substr(i + 1, 2);
            out += static_cast<char>(std::strtoul(hex.c_str(), nullptr, 16));
            i += 2;
        }
        else if (value[i] == '+')
        {
            out += ' ';
        }
        else
        {
            out += value[i];
        }
    }
    return out;
}

std::string domain_from_token(const std::string& token)
{
    return token == "-" ? std::string() : token;
}

bool read_file(const std::string& path, std::string& out)
{
    std::ifstream file(path, std::ios::binary);
    if (!file)
        return false;
    std::ostringstream buffer;
    buffer << file.rdbuf();
    out = buffer.str();
    return true;
}

std::string exe_dir()
{
#ifdef _WIN32
    char path[MAX_PATH]{};
    const DWORD n = ::GetModuleFileNameA(nullptr, path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        return ".";
    std::string full(path);
#else
    char path[4096]{};
    const ssize_t n = ::readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (n <= 0)
        return ".";
    std::string full(path, static_cast<size_t>(n));
#endif
    const auto slash = full.find_last_of("/\\");
    if (slash == std::string::npos)
        return ".";
    return full.substr(0, slash);
}

std::string load_index_html()
{
    const std::string dir = exe_dir();
    const std::string candidates[] = {
        dir + "/index.html",
        dir + "/agent/index.html",
        dir + "/../agent/index.html",
        "agent/index.html",
        "index.html"
    };
    std::string html;
    for (const auto& path : candidates)
    {
        if (read_file(path, html))
            return html;
    }
    return "<!DOCTYPE html><html><body>index.html not found</body></html>";
}

void add_unique(std::vector<std::string>& items, const std::string& value)
{
    for (const auto& item : items)
    {
        if (item == value)
            return;
    }
    items.push_back(value);
}

bool registry_exists(const std::string& domain)
{
    smc lib(domain);
    return !lib.list_topics().empty() || !lib.list_publishers().empty() || !lib.list_subscribers().empty();
}

std::vector<std::string> discover_domains(const std::vector<std::string>& requested)
{
    std::vector<std::string> domains;
    for (const auto& domain : requested)
        add_unique(domains, domain);

#ifdef __linux__
    DIR* dir = ::opendir("/dev/shm");
    if (dir != nullptr)
    {
        while (dirent* entry = ::readdir(dir))
        {
            const std::string name = entry->d_name;
            if (name == "smc_registry")
                add_unique(domains, "");
            const std::string suffix = ".smc_registry";
            if (name.size() > suffix.size() &&
                name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0)
            {
                add_unique(domains, name.substr(0, name.size() - suffix.size()));
            }
        }
        ::closedir(dir);
    }
#else
    if (registry_exists(""))
        add_unique(domains, "");
    if (registry_exists("chat"))
        add_unique(domains, "chat");
#endif

    if (domains.empty())
        add_unique(domains, requested.empty() ? "chat" : requested.front());
    return domains;
}

smc& domain_client(std::map<std::string, smc*>& clients, const std::string& domain)
{
    auto it = clients.find(domain);
    if (it != clients.end())
        return *it->second;
    smc* client = new smc(domain);
    clients[domain] = client;
    return *client;
}

std::string participants_json(const std::vector<smc_registry::Participant>& items)
{
    std::ostringstream out;
    out << "[";
    for (size_t i = 0; i < items.size(); ++i)
    {
        if (i != 0)
            out << ",";
        out << "{\"node\":\"" << json_escape(items[i].node) << "\""
            << ",\"pid\":" << items[i].pid
            << ",\"start_id\":\"" << items[i].start_id << "\""
            << ",\"type_hash\":\"" << hex_u64(items[i].type_hash) << "\"}";
    }
    out << "]";
    return out.str();
}

struct FrameView
{
    bool available = false;
    std::string encoding = "unknown";
    std::string value;
    bool publisher_alive = false;
};

FrameView read_frame(smc& lib, const std::string& topic)
{
    FrameView frame;

    // Сначала сериализованный кадр: map_existing_region открывает сегмент целиком.
    // Если сначала открыть тот же топик как int, в кэш попадёт слишком короткий вид.
    std::string text;
    if (lib.read_smc_data<std::string>(topic, text, nullptr, false))
    {
        frame.available = true;
        frame.encoding = "string";
        frame.value = text;
        frame.publisher_alive = lib.publisher_alive<std::string>(topic);
        return frame;
    }

    int int_value = 0;
    if (lib.read_smc_data<int>(topic, int_value, nullptr, false))
    {
        frame.available = true;
        frame.encoding = "int";
        frame.value = std::to_string(int_value);
        frame.publisher_alive = lib.publisher_alive<int>(topic);
        return frame;
    }

    frame.publisher_alive = lib.publisher_alive<std::string>(topic) || lib.publisher_alive<int>(topic);
    return frame;
}

std::string topic_summary_json(smc& lib, const std::string& topic)
{
    const auto publishers = lib.list_publishers(topic);
    const auto subscribers = lib.list_subscribers(topic);
    const uint64_t type_hash = !publishers.empty() ? publishers.front().type_hash
                             : (!subscribers.empty() ? subscribers.front().type_hash : 0);
    const FrameView frame = read_frame(lib, topic);

    std::ostringstream out;
    out << "{\"name\":\"" << json_escape(topic) << "\""
        << ",\"publishers\":" << publishers.size()
        << ",\"subscribers\":" << subscribers.size()
        << ",\"type_hash\":\"" << hex_u64(type_hash) << "\""
        << ",\"publisher_alive\":" << (frame.publisher_alive ? "true" : "false")
        << "}";
    return out.str();
}

std::string handle_api(const std::string& path,
                       const std::vector<std::string>& requested_domains,
                       std::map<std::string, smc*>& clients)
{
    if (path == "/api/health")
        return "{\"ok\":true,\"machine\":\"local\",\"version\":1}";

    const auto domains = discover_domains(requested_domains);
    if (path == "/api/domains")
    {
        std::ostringstream out;
        out << "{\"domains\":[";
        for (size_t i = 0; i < domains.size(); ++i)
        {
            if (i != 0)
                out << ",";
            out << "\"" << json_escape(domains[i]) << "\"";
        }
        out << "]}";
        return out.str();
    }

    const std::string prefix = "/api/domains/";
    if (path.compare(0, prefix.size(), prefix) != 0)
        return "{\"error\":\"not found\"}";

    const std::string rest = path.substr(prefix.size());
    const auto slash = rest.find('/');
    const std::string domain = domain_from_token(url_decode(slash == std::string::npos ? rest : rest.substr(0, slash)));
    smc& lib = domain_client(clients, domain);

    if (slash == std::string::npos)
        return "{\"error\":\"not found\"}";

    const std::string tail = rest.substr(slash + 1);
    if (tail == "topics")
    {
        const auto topics = lib.list_topics();
        std::ostringstream out;
        out << "{\"domain\":\"" << json_escape(domain) << "\",\"topics\":[";
        for (size_t i = 0; i < topics.size(); ++i)
        {
            if (i != 0)
                out << ",";
            out << topic_summary_json(lib, topics[i]);
        }
        out << "]}";
        return out.str();
    }

    if (tail == "nodes")
    {
        struct Node
        {
            std::string name;
            uint32_t pid = 0;
            uint64_t start_id = 0;
            std::vector<std::string> publishes;
            std::vector<std::string> subscribes;
        };
        std::vector<Node> nodes;
        auto find_node = [&](const smc_registry::Participant& participant) -> Node& {
            for (auto& node : nodes)
            {
                if (node.pid == participant.pid && node.start_id == participant.start_id)
                {
                    if (node.name.empty())
                        node.name = participant.node;
                    return node;
                }
            }
            nodes.push_back(Node{participant.node, participant.pid, participant.start_id, {}, {}});
            return nodes.back();
        };

        for (const auto& publisher : lib.list_publishers())
            add_unique(find_node(publisher).publishes, publisher.topic);
        for (const auto& subscriber : lib.list_subscribers())
            add_unique(find_node(subscriber).subscribes, subscriber.topic);

        std::ostringstream out;
        out << "{\"domain\":\"" << json_escape(domain) << "\",\"nodes\":[";
        for (size_t i = 0; i < nodes.size(); ++i)
        {
            if (i != 0)
                out << ",";
            out << "{\"node\":\"" << json_escape(nodes[i].name) << "\""
                << ",\"pid\":" << nodes[i].pid
                << ",\"start_id\":\"" << nodes[i].start_id << "\""
                << ",\"publishes\":[";
            for (size_t j = 0; j < nodes[i].publishes.size(); ++j)
            {
                if (j != 0)
                    out << ",";
                out << "\"" << json_escape(nodes[i].publishes[j]) << "\"";
            }
            out << "],\"subscribes\":[";
            for (size_t j = 0; j < nodes[i].subscribes.size(); ++j)
            {
                if (j != 0)
                    out << ",";
                out << "\"" << json_escape(nodes[i].subscribes[j]) << "\"";
            }
            out << "]}";
        }
        out << "]}";
        return out.str();
    }

    const std::string topic_prefix = "topics/";
    if (tail.compare(0, topic_prefix.size(), topic_prefix) == 0)
    {
        const std::string topic = url_decode(tail.substr(topic_prefix.size()));
        const auto publishers = lib.list_publishers(topic);
        const auto subscribers = lib.list_subscribers(topic);
        const uint64_t type_hash = !publishers.empty() ? publishers.front().type_hash
                                 : (!subscribers.empty() ? subscribers.front().type_hash : 0);
        const FrameView frame = read_frame(lib, topic);

        std::ostringstream out;
        out << "{\"domain\":\"" << json_escape(domain) << "\""
            << ",\"topic\":\"" << json_escape(topic) << "\""
            << ",\"type_hash\":\"" << hex_u64(type_hash) << "\""
            << ",\"publisher_alive\":" << (frame.publisher_alive ? "true" : "false")
            << ",\"publishers\":" << participants_json(publishers)
            << ",\"subscribers\":" << participants_json(subscribers)
            << ",\"last_frame\":{\"available\":" << (frame.available ? "true" : "false")
            << ",\"encoding\":\"" << frame.encoding << "\""
            << ",\"value\":\"" << json_escape(frame.value) << "\"}}";
        return out.str();
    }

    return "{\"error\":\"not found\"}";
}

std::string http_response(int status, const char* type, const std::string& body)
{
    std::ostringstream out;
    out << "HTTP/1.1 " << status << (status == 200 ? " OK" : " Not Found") << "\r\n"
        << "Content-Type: " << type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Cache-Control: no-store\r\n"
        << "Connection: close\r\n\r\n"
        << body;
    return out.str();
}

#ifdef _WIN32
using socket_t = SOCKET;
constexpr socket_t kInvalid = INVALID_SOCKET;
void close_socket(socket_t sock) { closesocket(sock); }
#else
using socket_t = int;
constexpr socket_t kInvalid = -1;
void close_socket(socket_t sock) { close(sock); }
#endif

} // namespace

int main(int argc, char** argv)
{
    int port = kDefaultPort;
    std::vector<std::string> requested_domains;

    for (int i = 1; i < argc; ++i)
    {
        const std::string arg = argv[i];
        if (arg == "--port" && i + 1 < argc)
        {
            port = std::atoi(argv[++i]);
        }
        else if (arg == "--domain" && i + 1 < argc)
        {
            requested_domains.push_back(argv[++i]);
        }
        else if (arg == "--help")
        {
            std::cout << "smc_agent [--port 8787] [--domain chat]\n";
            return 0;
        }
    }

#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
    {
        std::cerr << "WSAStartup failed\n";
        return 1;
    }
#endif

    socket_t server = ::socket(AF_INET, SOCK_STREAM, 0);
    if (server == kInvalid)
    {
        std::cerr << "socket failed\n";
        return 1;
    }

    int reuse = 1;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (bind(server, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(server, 16) != 0)
    {
        std::cerr << "Cannot bind 127.0.0.1:" << port << "\n";
        close_socket(server);
        return 1;
    }

    const std::string index_html = load_index_html();
    std::map<std::string, smc*> clients;

    std::cout << "smc inspector: http://127.0.0.1:" << port << "\n";
    std::cout << "Read-only local agent. Ctrl+C to stop.\n";

    while (true)
    {
        socket_t client = accept(server, nullptr, nullptr);
        if (client == kInvalid)
            continue;

        std::string request;
        char buffer[1024];
        while (request.find("\r\n\r\n") == std::string::npos && request.size() < 8192)
        {
#ifdef _WIN32
            const int n = recv(client, buffer, sizeof(buffer), 0);
#else
            const int n = static_cast<int>(recv(client, buffer, sizeof(buffer), 0));
#endif
            if (n <= 0)
                break;
            request.append(buffer, buffer + n);
        }

        std::string method;
        std::string path;
        {
            std::istringstream line(request);
            line >> method >> path;
        }
        const auto query = path.find('?');
        if (query != std::string::npos)
            path.resize(query);

        std::string response;
        if (method == "GET" && (path == "/" || path == "/index.html"))
            response = http_response(200, "text/html; charset=utf-8", index_html);
        else if (method == "GET" && path.compare(0, 5, "/api/") == 0)
            response = http_response(200, "application/json; charset=utf-8",
                                     handle_api(path, requested_domains, clients));
        else
            response = http_response(404, "application/json; charset=utf-8", "{\"error\":\"not found\"}");

        send(client, response.data(), static_cast<int>(response.size()), 0);
        close_socket(client);
    }
}
