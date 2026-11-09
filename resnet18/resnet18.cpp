#include "infer.h"
#include "functional_options.h"

#include <cstdlib>
#include <exception>
#include <iostream>
#include <string>

namespace
{

[[noreturn]] void usage_and_exit(const char *argv0)
{
    std::cerr << "Usage: " << argv0
              << " START_IMAGE_ID END_IMAGE_ID [DNUM=3|4] [--inference-only]"
                 " [--relu=composite|chebyshev471]"
                 " [--bootstrap=legacy|single22]"
                 " [--conv-plaintext-cache-mb=N]"
                 " [--functional-relu] [--functional-degree 15|31] [--functional-bound B]"
                 " [--functional-profile PATH]"
              << std::endl;
    std::exit(1);
}

size_t parse_image_id(const char *value, const char *name)
{
    try
    {
        const std::string text(value);
        size_t parsed = 0;
        const unsigned long long result = std::stoull(text, &parsed, 10);
        if (text.empty() || text.front() == '-' || parsed != text.size())
        {
            throw std::invalid_argument("trailing characters");
        }
        return static_cast<size_t>(result);
    }
    catch (const std::exception &)
    {
        throw std::invalid_argument(std::string("invalid ") + name + ": " + value);
    }
}

size_t parse_dnum(const char *value)
{
    const size_t dnum = parse_image_id(value, "dnum");
    if (dnum != 3 && dnum != 4)
    {
        throw std::invalid_argument("dnum must be 3 or 4");
    }
    return dnum;
}

size_t parse_cache_mb(const std::string &argument)
{
    constexpr const char *prefix = "--conv-plaintext-cache-mb=";
    const std::string value = argument.substr(std::char_traits<char>::length(prefix));
    return parse_image_id(value.c_str(), "conv_plaintext_cache_mb");
}

} // namespace

int main(int argc, char **argv)
{
    if (argc < 3)
    {
        usage_and_exit(argv[0]);
    }

    try
    {
        const size_t start_image_id = parse_image_id(argv[1], "start_image_id");
        const size_t end_image_id = parse_image_id(argv[2], "end_image_id");
        ResNet18RunOptions options;
#ifdef RESNET18_DEFAULT_CHEBYSHEV
        options.use_chebyshev_relu = true;
#endif
#ifdef RESNET18_DEFAULT_SINGLE22
        options.use_single22_bootstrap = true;
#endif
        bool dnum_seen = false;
        for (int index = 3; index < argc; ++index)
        {
            const std::string argument(argv[index]);
            if (consume_functional_option(argument, index, argc, argv, options)) continue;
            if (argument == "--inference-only")
            {
                options.inference_only = true;
            }
            else if (argument.rfind("--relu=", 0) == 0)
            {
                const std::string mode = argument.substr(7);
                if (mode != "composite" && mode != "chebyshev471")
                    throw std::invalid_argument("--relu must be composite or chebyshev471");
                options.use_chebyshev_relu = (mode == "chebyshev471");
            }
            else if (argument.rfind("--bootstrap=", 0) == 0)
            {
                const std::string mode = argument.substr(12);
                if (mode != "legacy" && mode != "single22")
                    throw std::invalid_argument("--bootstrap must be legacy or single22");
                options.use_single22_bootstrap = (mode == "single22");
            }
            else if (argument.rfind("--conv-plaintext-cache-mb=", 0) == 0)
            {
                options.conv_plaintext_cache_mb = parse_cache_mb(argument);
            }
            else if (!dnum_seen)
            {
                options.dnum = parse_dnum(argv[index]);
                dnum_seen = true;
            }
            else
            {
                usage_and_exit(argv[0]);
            }
        }
        if (start_image_id > end_image_id)
        {
            throw std::invalid_argument("start_image_id must be <= end_image_id");
        }

        validate_functional_options(options);
        ResNet_imagenet_sparse(start_image_id, end_image_id, options);
        return 0;
    }
    catch (const std::exception &ex)
    {
        std::cerr << "resnet18 error: " << ex.what() << std::endl;
        return 1;
    }
}
