#pragma once
#include <set>
#include <vector>
// Exact rotations from the multiplexed network layout. Keep powers as a safe
// fallback for unchanged legacy helpers, and merge the prepared DFT rotations.
inline std::vector<int> resnet20_rotation_plan(int logn, const std::vector<int> &bootstrap,
                                               int input_h = 32)
{
    const int n = 1 << (logn - 1);
    std::set<int> steps{0};
    auto add = [&](int s)
    {
        s = (s % n + n) % n;
        if (s)
            steps.insert(s);
    };
    for(int baby=1;baby<std::min(128,n);++baby)add(baby);
    for(int giant=128;giant<n;giant+=128)add(giant);
    for (int s : bootstrap)
        add(s);
    for (int i = 0; i < logn - 1; ++i)
    {
        add(1 << i);
        add(-(1 << i));
    }
    auto conv = [&](int k, int h, int w, int ci, int ti, int pi, int co, int stride)
    {
        const int ko = k * stride, ho = h / stride, wo = w / stride,
                  to = (co + ko * ko - 1) / (ko * ko);
        int po = 1;
        while (2 * po * ko * ko * ho * wo * to <= n)
            po *= 2;
        for (int y = -1; y <= 1; ++y)
            for (int x = -1; x <= 1; ++x)
                add(k * k * w * y + k * x);
        for (int s = 1; s < k; s *= 2)
        {
            add(s);
            add(s * k * w);
        }
        if ((ti & (ti - 1)) == 0)
        {
            for (int s = 1; s < ti; s *= 2)
                add(s * k * k * h * w);
        }
        else
            for (int s = 0; s < ti; ++s)
                add(s * k * k * h * w);
        for (int j = 0; j < co; ++j)
            add((n / pi) * (j % pi) - j % ko - (j / (ko * ko)) * ko * ko * ho * wo -
                ((j % (ko * ko)) / ko) * ko * wo);
        for (int u = 1; u < po; ++u)
            add(-u * (n / po));
        return std::vector<int>{ko, ho, wo, co, to, po};
    };
    int input_p = 1;
    while (2 * input_p * 3 * input_h * input_h <= n)
        input_p *= 2;
    auto layout = conv(1, input_h, input_h, 3, 3, input_p, 16, 1);
    for (int stage = 0; stage < 3; ++stage)
        for (int block = 0; block < 3; ++block)
        {
            auto old = layout;
            int stride = stage > 0 && block == 0 ? 2 : 1;
            layout = conv(old[0], old[1], old[2], old[3], old[4], old[5], 16 << stage, stride);
            layout = conv(layout[0], layout[1], layout[2], layout[3], layout[4], layout[5],
                          16 << stage, 1);
            if (stride == 2)
            {
                int k = old[0], h = old[1], w = old[2], t = old[4], ko = 2 * k, ho = h / 2,
                    wo = w / 2;
                for (int a = 0; a < k; ++a)
                    for (int b = 0; b < t; ++b)
                    {
                        int c = ((k * b + a) % (2 * ko)) / 2, d = (k * b + a) % 2,
                            e = (k * b + a) / (2 * ko);
                        add(k * k * h * w * b + k * w * a - ko * ko * ho * wo * e - ko * wo * c -
                            k * d - ko * ko * ho * wo * (t / 8));
                    }
                for (int u = 1; u < layout[5]; ++u)
                    add(-u * (n / layout[5]));
            }
        }
    int k = layout[0], h = layout[1], w = layout[2], t = layout[4];
    for (int s = 1; s < w; s *= 2)
        add(s * k);
    for (int s = 1; s < h; s *= 2)
        add(s * k * k * w);
    for (int s = 0; s < k; ++s)
        for (int u = 0; u < t; ++u)
            add(-(k * u + s) * k + k * k * h * w * u + k * w * s);
    for (int s = 1; s < 8; ++s)
        add(s);
    for (int s = -16; s <= 56; s += 8)
        add(s);
    return {steps.begin(), steps.end()};
}
