# ResNet18 ImageNet

两个环维度共用 [NeuJeans Q20 推理程序](../resnet_neujeans/README.zh-CN.md)。
本目录的 `model_config.h` 定义网络结构和输入路径，`bootstrap.cpp` 配置 Q20 模数链和运行环境。
本目录提供 `pretrained_parameters/resnet18_imagenet` 权重、`testFile` 输入和
`functional_profiles/distribution_d31` 中 17 个位置的 D31 系数。
