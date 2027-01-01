#include "logger.hpp"

#include <stdlib.h>
#include <unistd.h>

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <utility>

using namespace std;
using namespace std::string_literals;
using namespace tbd;

namespace {
template <typename T>
string to_string(const T& value)
{
    if constexpr (is_convertible_v<T, string_view>) {
        return string(string_view(value));
    } else if constexpr (is_arithmetic_v<T>) {
        return std::to_string(value);
    }

    static_assert(is_convertible_v<T, string_view> || is_arithmetic_v<T>,
                  "Unsupported type for string concatenation");
    return "";
}

template <typename... Args>
void command(const Args&... args)
{
    string cmd;
    cmd.reserve(128);
    (cmd += ... += to_string(args));
    printf("$ %s\n", cmd.c_str());
    [[maybe_unused]] int ret = system(cmd.c_str());
}

char filepath[32] = {0};

}  // namespace

void process(logger& logger, bool is_file)
{
    logger.set_level("debug");

    logger.info("hello from %s", "main thread");
    auto thr = thread([&] {
        logger.trace("this is trace message");
        logger.debug("this is debug message");
        logger.error("this is %ld times emergency message!", 1 + random() % 10000);
    });
    thr.join();

    // const string&
    string s1("s1");
    logger.info("%s", s1);

    // string&&
    logger.info("%s", "s2"s);

    // string_view
    string_view s3("s3");
    logger.info("%s", s3);

    // string_view&&
    logger.info("%s", string_view("s4"));

    // const char *
    logger.info("%s", "s5");

    // char *
    char s6[] = {'s', '6', '\0'};
    logger.info("%s", s6);

    // single string ending with conversion specifier
    logger.info(string_view("100%"));

    logger.flush();

    if (is_file) {
        puts("---");
        command("cat ", filepath);

        puts("---");
        command("mv ", filepath, " ", filepath + ".bak"s);
        puts("# reopen and write");

        logger.info("before reopen");
        logger.reopen();
        logger.info("after reopen");
        logger.flush();

        command("ls -li ", filepath + "*"s);
        command("cat ", filepath);

        puts("---");
        puts("# rotate and write");

        logger.rotate();
        logger.info("after rotate");
        logger.flush();

        command("ls -li ", filepath + "*"s);
        command("cat ", filepath);

        puts("---");
        command("rm -fv ", filepath + "*"s);
    }

    logger.flush(true);
    logger.close();
    logger.flush();  // no-op
}

int main()
{
    srandom(time(nullptr));
    auto rand = 1 + random() % 10000;
#if 1
    sprintf(filepath, "test-%ld.log", rand);
#else
    sprintf(filepath, "/dev/stdout");
#endif

    puts("=== file sink ===");
    {
        logger logger("file", filepath);
        process(logger, true);
    }

    puts("");
    puts("=== stream sink (cout) ===");
    {
        logger logger("ostream", std::cout);
        process(logger, false);
    }

    puts("");
    puts("=== stream sink (fstream) ===");
    {
        logger logger("fstream", ofstream(filepath));
        process(logger, false);
        command("cat ", filepath);
        puts("---");
        command("rm -fv ", filepath + "*"s);
    }

    puts("");
    puts("=== stream sink (sstream) ===");
    {
        ostringstream ss;
        logger logger("sstream", ss);
        process(logger, false);
        puts(ss.str().c_str());
    }
}
