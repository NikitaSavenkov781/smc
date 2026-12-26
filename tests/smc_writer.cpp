#include "smc.hpp"

#include <chrono>
#include <csignal>
#include <iostream>
#include <thread>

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
    middleware.set_node_name("demo_writer");
    smc::Publisher<int> pub(middleware, "demo_topic");

    std::cout << "Writer started. Topic: demo_topic\n";
    std::cout << "Press Ctrl+C to stop.\n";

    int value = 1;
    while (g_running)
    {
        if (!pub.write(value))
        {
            std::cerr << "Write failed for value " << value << "\n";
            return 1;
        }

        std::cout << "Wrote: " << value << std::endl;
        ++value;
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
    }

    std::cout << "Writer stopped.\n";
    return 0;
}
