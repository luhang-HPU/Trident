#include "infer_config.h"

namespace fs = std::filesystem;

fs::path resnet20_root()
{
    return fs::path(__FILE__).parent_path();
}

fs::path weights_root()
{
    return resnet20_root() / "pretrained_parameters";
}

fs::path data_root()
{
    return resnet20_root() / "testFile";
}
