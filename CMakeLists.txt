cmake_minimum_required(VERSION 3.16)
project(agentnet CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
add_compile_options(-Wall -Wextra)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

# Embed the dashboard page (web/index.html) into the binary so it is a single self-contained executable.
file(READ ${CMAKE_SOURCE_DIR}/web/index.html DASH_HTML)
configure_file(src/dashboard_html.hpp.in ${CMAKE_BINARY_DIR}/generated/dashboard_html.hpp @ONLY)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${CMAKE_SOURCE_DIR}/web/index.html)

add_library(agentnet_core STATIC
  src/crypto.cpp src/network.cpp src/ui.cpp src/world.cpp src/workflow.cpp
  src/attacks.cpp src/report.cpp src/demo.cpp src/server.cpp)
target_include_directories(agentnet_core PUBLIC src ${CMAKE_BINARY_DIR}/generated)
target_link_libraries(agentnet_core PUBLIC OpenSSL::Crypto Threads::Threads)

add_executable(agentnet src/main.cpp)
target_link_libraries(agentnet PRIVATE agentnet_core)

enable_testing()
add_executable(agentnet_tests tests/tests.cpp)
target_link_libraries(agentnet_tests PRIVATE agentnet_core)
add_test(NAME agentnet_tests COMMAND agentnet_tests)
