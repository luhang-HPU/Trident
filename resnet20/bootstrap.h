#pragma once

#include "infer_runtime.h"
#include "functional_bootstrap.h"

PoseidonRuntime make_poseidon_runtime(const trident::FunctionalBootstrapPlan &plan);
