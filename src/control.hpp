// The control socket serves live configuration, DHCP management and
// statistics to whoever may write to the socket (`natrouter ctl ...`).
//
// One command per connection: a line in, lines out, the last of which is
// "ok" or "error: ...". Everything here runs on the main lcore. A change is
// made on a copy of the rules and forwards in use, checked as the
// configuration is, and handed whole to worker 0, which puts it in place
// between two rounds of every worker (Shared::rules_new, Worker::rules_apply):
// the packet path never sees half of a change and takes no lock for it.
// ctl save writes a separate policy snapshot. The startup file stays intact.
#pragma once
#include <functional>
#include <string>

#include "worker.hpp"

namespace nr {

constexpr const char* CONTROL_DEFAULT_PATH = "/run/natrouter/control";

// What a command needs from whoever runs it: the router's main loop, or a test.
constexpr size_t POLICY_MAX = 16u << 20;
struct ControlHooks {
    std::function<bool(Config&)> reload;
    // Hands a set of rules and forwards to the workers and waits until it is
    // in place; the set then holds the one that was in use. False when the
    // workers did not take it: nothing changed.
    std::function<bool(RuleSet&)> apply;
    std::function<std::string()> stats;  // the statistics, as they are printed
    std::function<uint64_t()> clock;     // the router's clock (clock_ms) where it is not the machine's: a test
};

// Runs one command and returns the answer. changed: set when it changed something.
std::string control_exec(Shared& sh, const std::string& line, const ControlHooks& hooks, bool* changed = nullptr);

class Control {
public:
    ~Control() { close(); }
    // Listens on `path`: a socket of mode 0600 (0660 with a group), in the place of one a dead router left.
    bool open(const std::string& path, std::string& err, const std::string& group = {});
    // Waits up to wait_ms for clients and answers those that came (a few at most, each given a short time to speak).
    void serve(Shared& sh, const ControlHooks& hooks, int wait_ms);
    void close();

private:
    int fd_ = -1;
    std::string path_;
};

// One command sent to a router. False when it could not be asked (err says why).
bool control_request(const std::string& path, const std::string& line, std::string& reply, std::string& err);
// `natrouter ctl [-s PATH] WORDS...`: prints the answer; 0 when it ends with "ok", 1 on an error, 2 when no router answered.
int control_client(int argc, char** argv);

}  // namespace nr
