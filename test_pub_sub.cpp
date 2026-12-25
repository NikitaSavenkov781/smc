#include "smc.hpp"
#include <iostream>

int main() {
    smc middleware;

    // Test Publisher
    smc::Publisher<int> pub(middleware, "test_topic");
    bool write_ok = pub.write(42);
    std::cout << "Publisher write result: " << write_ok << std::endl;

    // Test Subscriber
    smc::Subscriber<int> sub(middleware, "test_topic");
    int val;
    bool has = sub.has_new_data();
    std::cout << "Has new data: " << has << std::endl;
    
    bool read_ok = sub.read(val);
    std::cout << "Read result: " << read_ok << ", value: " << val << std::endl;

    return 0;
}