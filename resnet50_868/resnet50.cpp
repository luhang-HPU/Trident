#include "infer.h"
#include "functional_options.h"

#include <cstdlib>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

[[noreturn]] void usage_and_exit(const char *argv0) {
    std::cerr << "Usage: " << argv0
              << " START_IMAGE_ID END_IMAGE_ID [DNUM=3|4] [--functional-relu] [--functional-degree "
                 "15|31] [--functional-bound B]"
              << std::endl;
    std::exit(1);
}

std::size_t parse_image_id(const char *value, const char *name) {
    try {
        const std::string text(value);
        std::size_t parsed = 0;
        const unsigned long long result = std::stoull(text, &parsed, 10);
        if (text.empty() || text.front() == '-' || parsed != text.size()) {
            throw std::invalid_argument("trailing characters");
        }
        return static_cast<std::size_t>(result);
    } catch (const std::exception &) {
        throw std::invalid_argument(std::string("invalid ") + name + ": " + value);
    }
}

std::size_t parse_dnum(const char *value) {
    const std::size_t dnum = parse_image_id(value, "dnum");
    if (dnum != 3 && dnum != 4) {
        throw std::invalid_argument("dnum must be 3 or 4");
    }
    return dnum;
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 3) {
        usage_and_exit(argv[0]);
    }

    try {
        const std::size_t start_image_id = parse_image_id(argv[1], "start_image_id");
        const std::size_t end_image_id = parse_image_id(argv[2], "end_image_id");
        ResNet50RunOptions options;
        bool dnum_seen = false;
        bool p1_requested = false;
        for (int i = 3; i < argc; ++i) {
            const std::string argument(argv[i]);
            if (argument == "--inference-only") {
                options.inference_only = true;
                continue;
            }
            if (argument == "--p1") {
                options.functional_relu = true;
                options.functional_degree = 31;
                p1_requested = true;
                continue;
            }
            if (argument == "--fast") {
                options.functional_relu = true;
                options.functional_degree = 31;
                options.inference_only = true;
                options.dnum = 4;
                continue;
            }
            if (consume_functional_option(argument, i, argc, argv, options))
                continue;
            if (dnum_seen)
                usage_and_exit(argv[0]);
            options.dnum = parse_dnum(argv[i]);
            dnum_seen = true;
        }
        if (p1_requested)
            options.dnum = 22;
        validate_functional_options(options);
        if (start_image_id > end_image_id) {
            throw std::invalid_argument("start_image_id must be <= end_image_id");
        }

        ResNet50_imagenet_sparse(start_image_id, end_image_id, options);
        return 0;
    } catch (const std::exception &ex) {
        std::cerr << "resnet50 error: " << ex.what() << std::endl;
        return 1;
    }
}
