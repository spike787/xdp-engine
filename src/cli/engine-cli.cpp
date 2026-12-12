// SPDX-License-Identifier: MIT
#include <iostream>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <command> [args...]\n";
        return 1;
    }
    
    std::string cmd;
    for (int i = 1; i < argc; ++i) {
        if (i > 1) cmd += " ";
        cmd += argv[i];
    }
    
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        std::cerr << "socket error\n";
        return 1;
    }
    
    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, "/run/xdp_engine.sock", sizeof(addr.sun_path) - 1);
    
    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        const int err = errno;
        if (err == ENOENT || err == ECONNREFUSED) {
            std::cerr << "engine-cli: the engine isn't running (no " << addr.sun_path << ").\n";
        } else if (err == EACCES || err == EPERM) {
            std::cerr << "engine-cli: permission denied on " << addr.sun_path << ".\n"
                      << "Use sudo, or join the xdp-engine group (sudo usermod -aG xdp-engine $USER),\n"
                      << "then log out and back in.\n";
        } else {
            std::cerr << "engine-cli: cannot connect to " << addr.sun_path << ": " << std::strerror(err) << "\n";
        }
        close(fd);
        return 1;
    }
    
    (void)!write(fd, cmd.c_str(), cmd.length());
    
    char buf[1024];
    while (true) {
        int n = read(fd, buf, sizeof(buf) - 1);
        if (n <= 0) break;
        buf[n] = '\0';
        std::cout << buf;
    }
    
    close(fd);
    return 0;
}
