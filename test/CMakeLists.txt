add_executable(aurelia_test test_main.cpp)
target_link_libraries(aurelia_test PRIVATE aurelia_core)
add_test(NAME aurelia_unit COMMAND aurelia_test)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../fuzz/fuzz_deserialize_standalone.cpp")
    add_executable(aurelia_fuzz_deserialize ../fuzz/fuzz_deserialize_standalone.cpp)
    target_link_libraries(aurelia_fuzz_deserialize PRIVATE aurelia_core)
endif()

# Adversarial peer for the F66 campaign: real AUTH2 client injecting crafted
# blocks into a live serve node. Built only with tests on.
add_executable(aurelia_adversarial_peer adversarial_peer.cpp)
target_link_libraries(aurelia_adversarial_peer PRIVATE aurelia_core)

# F68 benchmark tool (measurement only, not a test).
add_executable(aurelia_bench bench_mining.cpp)
target_link_libraries(aurelia_bench PRIVATE aurelia_core)
