cmake_minimum_required(VERSION 3.14)
project(networking LANGUAGES C CXX)

# ---- Policy ----
cmake_policy(SET CMP0135 NEW)

# ---- Language standards ----
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ---- Options ----
option(BUILD_TESTING "Build tests" ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Sanitizer builds: cmake -DSTACK_SANITIZE=address (ASan + UBSan) or =thread (TSan).
# Use a separate build directory for each.
set(STACK_SANITIZE "" CACHE STRING "Sanitizer for all targets: '', 'address' or 'thread'")
if(STACK_SANITIZE STREQUAL "address")
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -g)
  add_link_options(-fsanitize=address,undefined)
elseif(STACK_SANITIZE STREQUAL "thread")
  add_compile_options(-fsanitize=thread -g)
  add_link_options(-fsanitize=thread)
elseif(NOT STACK_SANITIZE STREQUAL "")
  message(FATAL_ERROR "STACK_SANITIZE must be empty, 'address' or 'thread'")
endif()

# Log level (include/log.h): ERR, WARN, INFO or DEBUG. Empty: INFO for the library and the
# examples, DEBUG for unit_tests, system_tests and interop_peer (the tests discard it unless
# STACK_LOG is set).
set(STACK_LOG_LEVEL "" CACHE STRING "Stack log level: '', ERR, WARN, INFO or DEBUG")
set(STACK_LOG_LEVELS ERR WARN INFO DEBUG)
if(NOT STACK_LOG_LEVEL STREQUAL "" AND NOT STACK_LOG_LEVEL IN_LIST STACK_LOG_LEVELS)
  message(FATAL_ERROR "STACK_LOG_LEVEL must be empty, ERR, WARN, INFO or DEBUG")
endif()

# sets the log level of target: STACK_LOG_LEVEL if given, otherwise default
function(stack_log_level target default)
  set(level ${default})
  if(NOT STACK_LOG_LEVEL STREQUAL "")
    set(level ${STACK_LOG_LEVEL})
  endif()
  target_compile_definitions(${target} PRIVATE STACK_LOG_LEVEL=LOG_LVL_${level})
endfunction()

# ---- Source files ----
# Stack source files shared by the library and the tests.
# time_now.c is not in this list: the unit tests link a controllable clock instead, see
# tests/fakes. The test targets also link tests/fakes/fake_random.c, the drop-rate control
# for the STACK_FAULT_INJECTION build (interop_peer).
set(STACK_SOURCES
  src/api.c
  src/arp.c
  src/buffer_pool.c
  src/byte_ring_buffers.c
  src/checksum.c
  src/constants.c
  src/ethernet.c
  src/hash.c
  src/heap.c
  src/icmp.c
  src/icmp_socket.c
  src/ipv4.c
  src/layer_router.c
  src/log.c
  src/nw_interface.c
  src/pkt_result.c
  src/pkt_ring_buffer.c
  src/queue.c
  src/routing_table.c
  src/socket_manager.c
  src/sockfd_manager.c
  src/stack_constructor.c
  src/stack_lifecycle.c
  src/stack_tx_worker.c
  src/syn_cookie.c
  src/tap.c
  src/tcp.c
  src/tcp_conn_socket.c
  src/tcp_conn_htable.c
  src/tcp_listener_htable.c
  src/tcp_listener_socket.c
  src/tcp_loss_recovery.c
  src/tcp_options.c
  src/tcp_segment.c
  src/timer.c
  src/timer_worker.c
  src/udp.c
  src/udp_hashtable.c
  src/udp_socket.c
  src/window_helpers.c
)

# ---- The stack library ----
# What programs link. include/ is its interface: api.h, log.h and the types they use.
add_library(stack STATIC ${STACK_SOURCES} src/time_now.c)
target_include_directories(stack PUBLIC include PRIVATE src)
target_compile_options(stack PRIVATE -Wall -Wextra)
target_link_libraries(stack PUBLIC pthread)
stack_log_level(stack INFO)

# ---- Examples ----
# file_transfer: the stack on tap0 sends a file to itself over loopback (needs root)
add_executable(file_transfer examples/file_transfer/main.c examples/file_transfer/app.c)
target_compile_options(file_transfer PRIVATE -Wall -Wextra -rdynamic)
target_link_libraries(file_transfer PRIVATE stack)
stack_log_level(file_transfer INFO)

# udp_echo: a UDP echo server on tap0, port 9001 (needs root)
add_executable(udp_echo examples/udp_echo/main.c)
target_compile_options(udp_echo PRIVATE -Wall -Wextra)
target_link_libraries(udp_echo PRIVATE stack)
stack_log_level(udp_echo INFO)

# ping: pings an address from the stack through a ping socket (needs root)
add_executable(ping examples/ping/main.c)
target_compile_options(ping PRIVATE -Wall -Wextra)
target_link_libraries(ping PRIVATE stack)
stack_log_level(ping INFO)

# ---- Tests ----
# unit_tests:   one stack, no threads, fake clock; the test plays the remote peer
# system_tests: two stacks on their real threads, connected by a simulated lossy link
# interop_peer: the stack on tap0, driven by tests/interop/run_interop.sh against Linux
if(BUILD_TESTING)
  include(CTest)
  include(FetchContent)

  FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/03597a01ee50ed33e9dfd640b249b4be3799d395.zip
  )

  set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(googletest)

  set(TEST_SUPPORT_SOURCES
    tests/support/harness.c
    tests/support/wire.cpp
    tests/support/test_main.cpp
    tests/fakes/fake_random.c
  )
  set(TEST_INCLUDE_DIRS
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/tests/support
    ${CMAKE_SOURCE_DIR}/tests/fakes
    ${CMAKE_SOURCE_DIR}/tests/unit
    ${CMAKE_SOURCE_DIR}/tests/system
  )

  file(GLOB UNIT_TEST_FILES CONFIGURE_DEPENDS tests/unit/*.cpp)
  add_executable(unit_tests EXCLUDE_FROM_ALL
    ${STACK_SOURCES} ${TEST_SUPPORT_SOURCES} tests/fakes/fake_time.c tests/fakes/fake_alloc.c
    ${UNIT_TEST_FILES})
  # fake_alloc.c: makes a chosen allocation fail
  target_link_options(unit_tests PRIVATE -Wl,--wrap=malloc -Wl,--wrap=calloc)

  file(GLOB SYSTEM_TEST_FILES CONFIGURE_DEPENDS tests/system/*.cpp)
  add_executable(system_tests EXCLUDE_FROM_ALL
    ${STACK_SOURCES} ${TEST_SUPPORT_SOURCES} src/time_now.c ${SYSTEM_TEST_FILES})

  foreach(t unit_tests system_tests)
    target_include_directories(${t} PRIVATE ${TEST_INCLUDE_DIRS})
    target_compile_options(${t} PRIVATE -Wall -Wextra)
    target_link_libraries(${t} PRIVATE GTest::gtest pthread)
    stack_log_level(${t} DEBUG)
  endforeach()

  add_executable(interop_peer EXCLUDE_FROM_ALL
    ${STACK_SOURCES} src/time_now.c tests/fakes/fake_random.c tests/interop/interop_peer.c)
  target_include_directories(interop_peer PRIVATE ${TEST_INCLUDE_DIRS})
  target_compile_options(interop_peer PRIVATE -Wall -Wextra)
  target_link_libraries(interop_peer PRIVATE pthread)
  stack_log_level(interop_peer DEBUG) # to interop-logs/<case>.stack.err

  # deliberate TCP send drops (send_tcp_down), interop runs only; no other build has them
  target_compile_definitions(interop_peer PRIVATE STACK_FAULT_INJECTION)

  # builds both suites and runs every test in its own process, so a hang or crash in
  # one test can't take the others with it: cmake --build build --target check
  add_custom_target(check
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure -j 4
    DEPENDS unit_tests system_tests
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
    USES_TERMINAL)

  include(GoogleTest)
  gtest_discover_tests(unit_tests DISCOVERY_MODE PRE_TEST PROPERTIES TIMEOUT 60)
  gtest_discover_tests(system_tests DISCOVERY_MODE PRE_TEST PROPERTIES TIMEOUT 600)
endif()

# ---- Formatting ----
find_program(CLANG_FORMAT clang-format REQUIRED)

file(GLOB_RECURSE ALL_SOURCE_FILES
     CONFIGURE_DEPENDS
     ${CMAKE_SOURCE_DIR}/src/*.c
     ${CMAKE_SOURCE_DIR}/src/*.h
     ${CMAKE_SOURCE_DIR}/include/*.h
     ${CMAKE_SOURCE_DIR}/examples/*.c
     ${CMAKE_SOURCE_DIR}/examples/*.h
)

add_custom_target(format
  COMMAND ${CLANG_FORMAT} -style=file -i ${ALL_SOURCE_FILES}
)

add_custom_target(check-format
  COMMAND ${CLANG_FORMAT} -style=file --dry-run --Werror ${ALL_SOURCE_FILES}
)
