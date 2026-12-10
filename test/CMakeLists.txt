add_executable(aurelia_test test_main.cpp)
target_link_libraries(aurelia_test PRIVATE aurelia_core)
add_test(NAME aurelia_unit COMMAND aurelia_test)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../fuzz/fuzz_deserialize_standalone.cpp")
    add_executable(aurelia_fuzz_deserialize ../fuzz/fuzz_deserialize_standalone.cpp)
    target_link_libraries(aurelia_fuzz_deserialize PRIVATE aurelia_core)
endif()
