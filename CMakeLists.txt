cmake_minimum_required(VERSION 3.21)
project(VeriSpecNative LANGUAGES CXX)
include(CTest)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(VERISPEC_BUILD_AST_LOCK "Build the Clang LibTooling AST-Lock indexer when LLVM/Clang development packages exist" ON)
add_subdirectory(native/indexer)
if(BUILD_TESTING)
  add_test(NAME native_indexer_detects_function_definition
    COMMAND $<TARGET_FILE:verispec-indexer> ${CMAKE_SOURCE_DIR}/tests/fixtures/native_sample.cpp)
  set_tests_properties(native_indexer_detects_function_definition PROPERTIES
    PASS_REGULAR_EXPRESSION "name.*twice")
endif()
if(VERISPEC_BUILD_AST_LOCK)
  find_package(LLVM CONFIG QUIET)
  find_package(Clang CONFIG QUIET)
  if(LLVM_FOUND AND Clang_FOUND)
    add_subdirectory(native/ast_lock)
    if(BUILD_TESTING)
      add_test(NAME native_ast_lock_emits_semantic_function
        COMMAND $<TARGET_FILE:verispec-ast-lock>
          ${CMAKE_SOURCE_DIR}/tests/fixtures/native_sample.cpp -- -std=c++17)
      set_tests_properties(native_ast_lock_emits_semantic_function PROPERTIES
        PASS_REGULAR_EXPRESSION "demo::twice")
    endif()
  else()
    message(STATUS "AST-Lock native target skipped: LLVM and Clang development packages were not found")
  endif()
endif()
