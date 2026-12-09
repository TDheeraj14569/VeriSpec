add_executable(verispec-ast-lock main.cpp)
target_include_directories(verispec-ast-lock SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS} ${CLANG_INCLUDE_DIRS})
target_compile_definitions(verispec-ast-lock PRIVATE ${LLVM_DEFINITIONS})
target_link_libraries(verispec-ast-lock PRIVATE clangTooling clangBasic clangAST clangFrontend clangLex)
