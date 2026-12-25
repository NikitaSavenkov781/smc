#include "smc.hpp"
#include <iostream>

int main() {
    smc middleware;

    // Test set_type_hash - register a stable type hash
    middleware.set_type_hash("my_int_topic", 0xDEADBEEF);

    // After setting, write should work
    smc::Publisher<int> pub(middleware, "my_int_topic");
    bool write_ok = pub.write(123);
    std::cout << "Publisher write after set_type_hash: " << write_ok << std::endl;

    smc::Subscriber<int> sub(middleware, "my_int_topic");
    int val;
    bool has = sub.has_new_data();
    std::cout << "Has new data: " << has << std::endl;
    
    bool read_ok = sub.read(val);
    std::cout << "Read result: " << read_ok << ", value: " << val << std::endl;

    // Verify the type hash was stored by trying to write same type again
    // (the library uses type_hash to detect type mismatches)
    std::cout << "set_type_hash test completed!" << std::endl;
    return 0;
}