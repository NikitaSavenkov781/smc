#include "smc.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>

namespace
{
volatile std::sig_atomic_t g_running = 1;
std::mutex g_io_mutex;

void on_signal(int)
{
    g_running = 0;
}

void print_line(const std::string& text)
{
    std::lock_guard<std::mutex> lock(g_io_mutex);
    std::cout << text << std::endl;
}
}

int main()
{
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    smc middleware("chat");
    middleware.set_node_name("alice");
    smc::Subscriber<std::string> sub(middleware, "bob_to_alice");

    print_line("Alice started. Domain: chat");
    print_line("Send topic: alice_to_bob, receive topic: bob_to_alice");
    print_line("Type a line and press Enter. Ctrl+C to stop.");

    std::atomic<bool> running{true};
    std::thread receiver([&] {
        while (running.load(std::memory_order_acquire) && g_running)
        {
            if (!sub.wait_for_data(std::chrono::milliseconds(200)))
                continue;

            std::string message;
            if (sub.read(message))
                print_line("Received: " + message);
        }
    });

    std::string line;
    while (g_running && std::getline(std::cin, line))
    {
        if (line.empty())
            continue;
        if (!middleware.write_smc_data<std::string>("alice_to_bob", line, false))
        {
            std::cerr << "Failed to send: " << line << "\n";
            break;
        }
        print_line("Sent: " + line);
    }

    running.store(false, std::memory_order_release);
    receiver.join();
    print_line("Alice stopped.");
    return 0;
}
