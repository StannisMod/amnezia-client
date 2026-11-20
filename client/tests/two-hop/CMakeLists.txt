cmake_minimum_required(VERSION 3.22)
project(amnezia_two_hop_contracts LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
find_package(Qt6 REQUIRED COMPONENTS Core Network Test)
find_package(OpenSSL REQUIRED)
enable_testing()
add_executable(test_two_hop_config
    ../testTwoHopConfig.cpp
    ../../core/models/selfhosted/twoHopConfig.cpp
    ../../core/utils/containerEnum.h
)
target_include_directories(test_two_hop_config PRIVATE ../..)
target_link_libraries(test_two_hop_config PRIVATE Qt6::Core Qt6::Test)
add_test(NAME TwoHopConfigTest COMMAND test_two_hop_config)
add_executable(test_two_hop_connection_check
    ../testTwoHopConnectionCheck.cpp
    ../../core/models/selfhosted/twoHopConnectionCheck.cpp
)
target_include_directories(test_two_hop_connection_check PRIVATE ../..)
target_link_libraries(test_two_hop_connection_check PRIVATE Qt6::Core Qt6::Network Qt6::Test OpenSSL::Crypto)
add_test(NAME TwoHopConnectionCheckTest COMMAND test_two_hop_connection_check)
add_executable(test_tunnel_health_probe
    ../testTunnelHealthProbe.cpp
    ../../core/utils/tunnelHealthProbe.cpp
)
target_include_directories(test_tunnel_health_probe PRIVATE ../..)
target_link_libraries(test_tunnel_health_probe PRIVATE Qt6::Core Qt6::Network Qt6::Test)
add_test(NAME TunnelHealthProbeTest COMMAND test_tunnel_health_probe)
