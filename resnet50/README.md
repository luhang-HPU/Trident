# ResNet50 ImageNet

两个环维度共用 [NeuJeans Q20 推理程序](../resnet_neujeans/README.zh-CN.md)。
本目录的 `model_config.h` 定义网络结构和输入路径，`bootstrap.cpp` 配置 Q20 模数链和运行环境。
本目录提供 `pretrained_parameters/resnet50_imagenet` 权重和 `testFile` 输入。
49 个位置的 D31 系数位于 [selected](functional_profiles/selected)。
`relu_approx.cpp`、`relu_approx.h` 和 `relu_param` 由 Qwen 使用。
