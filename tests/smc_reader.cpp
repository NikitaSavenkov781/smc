#include "smc.hpp"

#include <chrono>
#include <csignal>
#include <iostream>

namespace
{
volatile std::sig_atomic_t g_running = 1;

void on_signal(int)
{
    g_running = 0;
}
}

int main()
{
    std::signal(SIGINT, on_signal);
    std::signal(SIGTERM, on_signal);

    smc middleware;
    middleware.set_node_name("demo_reader");
    smc::Subscriber<int> sub(middleware, "demo_topic");

    std::cout << "Reader started. Waiting for data on topic demo_topic...\n";
    std::cout << "Press Ctrl+C to stop.\n";

    while (g_running)
    {
        // Короткий таймаут, чтобы Ctrl+C обрабатывался, пока писатель молчит.
        if (!sub.wait_for_data(std::chrono::milliseconds(200)))
            continue;

        int value = 0;
        if (sub.read(value))
            std::cout << "Read: " << value << std::endl;
    }

    std::cout << "Reader stopped.\n";
    return 0;
}
