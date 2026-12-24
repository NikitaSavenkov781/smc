cmake_minimum_required(VERSION 3.14)
project(smc VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(smc STATIC smc.cpp)

target_include_directories(smc PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

if(UNIX AND NOT APPLE)
    target_link_libraries(smc PUBLIC rt)
endif()
