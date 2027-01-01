#include "curl.hpp"

#include <iostream>

using namespace std;
using namespace tbd;

int main()
{
    curl::config c;
    c.resolve = {{"example.com", 443, "127.0.0.1"}};

    curl cli{c};
    cout << "GET sample\n";
    {
        auto res = cli.get("https://www.google.co.jp");
        cout << res.status << "\n";
        cout << "---\n";
        cout << res.body.substr(0, 128) << "\n";
        cout << "---\n";
        for (const auto& [n, vs] : res.headers) {
            cout << n << ":\t";
            for (const auto& v : vs) {
                cout << v << ", ";
            }
            cout << "\n";
        }
    }

    cout << "\n================\n";
    cout << "POST sample\n";
    {
        auto res =
            cli.post("http://www.google.co.jp",
                     {{"Authorization", "Bearer token"}, {"Content-Type", "application/json"}},
                     R"({"foo": 1, "bar": 2})");
        cout << res.status << "\n";
        cout << "---\n";
        cout << res.body << "\n";
        cout << "---\n";
        for (const auto& [n, vs] : res.headers) {
            cout << n << ":\t";
            for (const auto& v : vs) {
                cout << v << ", ";
            }
            cout << "\n";
        }
    }

    return 0;
}
