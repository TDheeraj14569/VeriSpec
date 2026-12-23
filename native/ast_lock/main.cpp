#include <clang/AST/AST.h>
#include <clang/AST/RecursiveASTVisitor.h>
#include <clang/Frontend/CompilerInstance.h>
#include <clang/Frontend/FrontendActions.h>
#include <clang/Tooling/CommonOptionsParser.h>
#include <clang/Tooling/Tooling.h>
#include <llvm/Support/CommandLine.h>
#include <llvm/Support/Error.h>
#include <llvm/Support/raw_ostream.h>

#include <cstdio>
#include <string>

namespace {
llvm::cl::OptionCategory Category("VeriSpec AST-Lock options");

std::string escapeJson(const std::string &input) {
  std::string result;
  for (unsigned char ch : input) {
    switch (ch) {
    case '"': result += "\\\""; break;
    case '\\': result += "\\\\"; break;
    case '\n': result += "\\n"; break;
    case '\r': result += "\\r"; break;
    case '\t': result += "\\t"; break;
    case '\b': result += "\\b"; break;
    case '\f': result += "\\f"; break;
    default:
      if (ch < 0x20) {
        char buf[8];
        std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(ch));
        result += buf;
      } else {
        result += static_cast<char>(ch);
      }
    }
  }
  return result;
}

class IndexVisitor : public clang::RecursiveASTVisitor<IndexVisitor> {
public:
  explicit IndexVisitor(clang::ASTContext &context)
      : source_(context.getSourceManager()) {}

  bool shouldEmit(clang::SourceLocation loc) const {
    if (loc.isInvalid()) return false;
    return source_.isWrittenInMainFile(source_.getSpellingLoc(loc));
  }

  bool VisitNamespaceDecl(clang::NamespaceDecl *decl) {
    if (decl->isImplicit() || !shouldEmit(decl->getLocation())) return true;
    llvm::outs() << "{\"kind\":\"namespace\",\"name\":\""
                 << escapeJson(decl->getQualifiedNameAsString()) << "\",\"file\":\""
                 << escapeJson(source_.getFilename(source_.getSpellingLoc(decl->getLocation())).str()) << "\",\"line\":"
                 << source_.getSpellingLineNumber(decl->getLocation()) << "}\n";
    return true;
  }

  bool VisitFunctionDecl(clang::FunctionDecl *decl) {
    if (decl->isImplicit() || !shouldEmit(decl->getLocation())) return true;
    std::string file = source_.getFilename(source_.getSpellingLoc(decl->getLocation())).str();
    if (file.empty()) return true;
    const bool isMethod = llvm::isa<clang::CXXMethodDecl>(decl);
    llvm::outs() << "{\"kind\":\"" << (isMethod ? "method" : "function") << "\",\"name\":\""
                 << escapeJson(decl->getQualifiedNameAsString()) << "\",\"return_type\":\""
                 << escapeJson(decl->getReturnType().getAsString()) << "\",\"definition\":"
                 << (decl->hasBody() ? "true" : "false") << ",\"file\":\""
                 << escapeJson(file) << "\",\"line\":"
                 << source_.getSpellingLineNumber(decl->getLocation()) << ",\"parameters\":[";
    for (unsigned i = 0; i < decl->getNumParams(); ++i) {
      if (i) llvm::outs() << ',';
      llvm::outs() << "\"" << escapeJson(decl->getParamDecl(i)->getType().getAsString()) << "\"";
    }
    llvm::outs() << "]}\n";
    return true;
  }

  bool VisitCXXRecordDecl(clang::CXXRecordDecl *decl) {
    if (!decl->isThisDeclarationADefinition() || decl->isImplicit() || !shouldEmit(decl->getLocation())) return true;
    llvm::outs() << "{\"kind\":\"class\",\"tag\":\"" << (decl->isStruct() ? "struct" : "class")
                 << "\",\"name\":\"" << escapeJson(decl->getQualifiedNameAsString()) << "\",\"file\":\""
                 << escapeJson(source_.getFilename(source_.getSpellingLoc(decl->getLocation())).str()) << "\",\"line\":"
                 << source_.getSpellingLineNumber(decl->getLocation()) << ",\"fields\":[";
    bool first = true;
    for (const auto *field : decl->fields()) {
      if (!first) llvm::outs() << ',';
      first = false;
      llvm::outs() << "{\"name\":\"" << escapeJson(field->getNameAsString())
                   << "\",\"type\":\"" << escapeJson(field->getType().getAsString()) << "\"}";
    }
    llvm::outs() << "]}\n";
    return true;
  }

  bool VisitDeclRefExpr(clang::DeclRefExpr *expr) {
    const auto *decl = expr->getDecl();
    if (!decl || !shouldEmit(expr->getLocation())) return true;
    llvm::outs() << "{\"kind\":\"symbol_reference\",\"name\":\""
                 << escapeJson(decl->getQualifiedNameAsString()) << "\",\"type\":\""
                 << escapeJson(expr->getType().getAsString()) << "\",\"file\":\""
                 << escapeJson(source_.getFilename(source_.getSpellingLoc(expr->getLocation())).str()) << "\",\"line\":"
                 << source_.getSpellingLineNumber(expr->getLocation()) << "}\n";
    return true;
  }

  bool VisitMemberExpr(clang::MemberExpr *expr) {
    const auto *member = expr->getMemberDecl();
    if (!member || !shouldEmit(expr->getMemberLoc())) return true;
    llvm::outs() << "{\"kind\":\"member_reference\",\"name\":\""
                 << escapeJson(member->getQualifiedNameAsString()) << "\",\"type\":\""
                 << escapeJson(expr->getType().getAsString()) << "\",\"file\":\""
                 << escapeJson(source_.getFilename(source_.getSpellingLoc(expr->getMemberLoc())).str()) << "\",\"line\":"
                 << source_.getSpellingLineNumber(expr->getMemberLoc()) << "}\n";
    return true;
  }

  bool VisitCallExpr(clang::CallExpr *expr) {
    clang::SourceLocation loc = expr->getExprLoc();
    if (!shouldEmit(loc)) return true;
    const auto *callee = expr->getDirectCallee();
    std::string calleeName;
    std::string calleeType = expr->getType().getAsString();
    if (callee) {
      calleeName = callee->getQualifiedNameAsString();
      calleeType = callee->getType().getAsString();
    } else if (const auto *calleeDecl = expr->getCalleeDecl()) {
      if (const auto *named = llvm::dyn_cast<clang::NamedDecl>(calleeDecl)) {
        calleeName = named->getQualifiedNameAsString();
      }
    }
    if (calleeName.empty()) {
      calleeName = "<indirect_call>";
    }
    llvm::outs() << "{\"kind\":\"call\",\"name\":\""
                 << escapeJson(calleeName) << "\",\"type\":\""
                 << escapeJson(calleeType) << "\",\"file\":\""
                 << escapeJson(source_.getFilename(source_.getSpellingLoc(loc)).str()) << "\",\"line\":"
                 << source_.getSpellingLineNumber(loc) << "}\n";
    return true;
  }

private:
  clang::SourceManager &source_;
};

class IndexConsumer : public clang::ASTConsumer {
public:
  explicit IndexConsumer(clang::ASTContext &context) : visitor_(context) {}
  void HandleTranslationUnit(clang::ASTContext &context) override {
    visitor_.TraverseDecl(context.getTranslationUnitDecl());
  }
private:
  IndexVisitor visitor_;
};

class IndexAction : public clang::ASTFrontendAction {
public:
  std::unique_ptr<clang::ASTConsumer> CreateASTConsumer(clang::CompilerInstance &compiler,
                                                        llvm::StringRef) override {
    return std::make_unique<IndexConsumer>(compiler.getASTContext());
  }
};
} // namespace

int main(int argc, const char **argv) {
  auto parser = clang::tooling::CommonOptionsParser::create(argc, argv, Category);
  if (!parser) {
    llvm::errs() << llvm::toString(parser.takeError()) << '\n';
    return 2;
  }
  clang::tooling::ClangTool tool(parser->getCompilations(), parser->getSourcePathList());
  return tool.run(clang::tooling::newFrontendActionFactory<IndexAction>().get());
}
