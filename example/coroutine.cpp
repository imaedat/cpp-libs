#define COROUTINE_USE_SETJMP
#include "coroutine.hpp"

#include <iostream>

using namespace std;
using namespace tbd;

#include <mutex>
static mutex mtx_;

void basic()
{
    puts("\n--- basic pattern ---");

    struct S
    {
        string s_;
        S()
            : s_(1024, 's')
        {
            cout << "S ctor (s_: " << s_.substr(0, 4) << "...)\n";
        }
        ~S() noexcept
        {
            cout << "S dtor\n";
        }
    };

    cout << "# normal\n";
    coroutine co1([](const auto& yield) {
        cout << "co1:hello";
        yield();
        cout << "co1:HELLO";
    });

    coroutine co2([](const auto& yield) {
        cout << "co2:world\n";
        yield();
        cout << "co2:WORLD\n";
        yield();
        throw 42;
    });

    co1.resume();
    cout << " -> ";
    co2.resume();

    co1.resume();
    cout << " -> ";
    auto co22 = move(co2);
    co22.resume();

    try {
        co22.resume();
        assert(false);
    } catch (...) {
        cout << "exception thrown in co2\n";
    }
    assert(!co22);
    assert(!co2);

    cout << "# nested\n";
    coroutine co3([](const auto& yield) {
        cout << "co3:hello -> ";
        coroutine cin([](const auto& yield) {
            cout << "cin:world\n";
            yield.yield();
            cout << "cin:HELLO -> ";
        });
        cin.resume();
        yield();
        cin.resume();
        cout << "co3:WORLD\n";
    });

    co3.resume();
    co3.resume();

    cout << "# unwind\n";
    coroutine co4([](const auto& ctx) {
        lock_guard lk(mtx_);
        ctx.exit();
    });
    co4.resume();
    if (mtx_.try_lock()) {
        cout << "co4: unlocked after exit\n";
        mtx_.unlock();
    }

    {
        coroutine co5([](const auto& yield) {
            lock_guard lk(mtx_);
            yield();
        });
        co5.resume();
        assert(!mtx_.try_lock());
    }
    if (mtx_.try_lock()) {
        cout << "co5: unlocked after dtor\n";
        mtx_.unlock();
    }

    {
        coroutine co6([](const auto& yield) {
            lock_guard lk(mtx_);
            yield();
        });
        coroutine co7([](const auto&) {
            if (mtx_.try_lock()) {
                cout << "co6: unlocked after moved away\n";
                mtx_.unlock();
            } else {
                assert(false);
            }
        });
        co6.resume();     // lock
        co6 = move(co7);  // unlock on dtor
        co6.resume();     // can lock
    }
}

void generator()
{
    puts("\n--- generator pattern ---");

    coroutine<int> gen([](const auto& yield) {
        int i = 0;
        while (true) {
            yield(i++);
        }
    });

    for (size_t i = 0; i < 10; ++i) {
        auto x = gen.resume();
        cout << *x << ", ";
    }
    cout << "..." << endl;
}

void copyable()
{
    puts("\n--- yields copyable object ---");

    string s("hello");
    coroutine<string, int> co1([s](const auto& yield, auto&& init) {
        cout << "co1: initial value: " << *init << endl;

        auto x = yield(s);
        cout << "co1: passed by env: " << *x << endl;

        [[maybe_unused]] auto m = yield("world");
        assert(false);
    });

    auto x = co1.resume(10);  // pass by arg w/ 1st resume
    cout << "env: yields by co1: " << *x << endl;
    auto y = co1.resume(20);  // pass to coroutine
    cout << "env: yields by co1: " << *y << endl;
}

void noncopyable()
{
    puts("\n--- yields non-copyable object ---");

    coroutine<unique_ptr<int>, unique_ptr<string>> co1([](const auto& ctx, auto&& init) {
        cout << "co1: initial value: " << **init << endl;

        auto up = make_unique<int>(10);
        auto x = ctx.yield(move(up));
        cout << "co1: passed by env: " << **x << endl;

        ctx.exit(make_unique<int>(20));
    });

    auto x = co1.resume(make_unique<string>("hello"));
    cout << "env: yields by co1: " << **x << endl;
    auto y = co1.resume(make_unique<string>("world"));
    cout << "env: yields by co1: " << **y << endl;
}

int main()
{
    basic();
    generator();
    copyable();
    noncopyable();

    cout << "\n=== ALL DONE ===\n";

    return 0;
}
