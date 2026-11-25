#include "legacy_s2c.h"
#include <cmath>
#include <iostream>
#include <stdexcept>

namespace trident::neujeans {
using namespace poseidon;
LegacyS2C::LegacyS2C(const PoseidonContext&context,CKKSEncoder&encoder,double phase,unsigned threads)
    :parallel_(context,threads) {
    const auto&params=*context.parameters_literal();
    HomomorphicDFTMatrixLiteral literal(decode,params.log_n(),params.log_slots(),1,{1},true,1,false,1,{params.log_slots()});
    auto raw=literal.gen_matrices();
    if(raw.size()!=1)throw std::logic_error("legacy S2C must be one matrix");
    const double gain=double(params.q()[0].value())/std::exp2(38)*phase;
    for(auto&[r,d]:raw[0])for(auto&v:d)v*=gain;
    std::cout<<"prepare legacy_s2c input_level=1 output_level=0 matrices=1 diagonals="<<raw[0].size()<<'\n';
    matrices_.data().resize(1);matrices_.set_step(1);
    gen_linear_transform_bsgs(matrices_.data()[0],matrices_.rot_index(),encoder,raw[0],1,
        double(params.q()[1].value()),1,params.log_slots(),std::min(128U,1U<<params.log_slots()));
}
Ciphertext LegacyS2C::evaluate(const Ciphertext&input,const GaloisKeys&keys)const {
    if(input.level()!=1||std::abs(input.scale()/std::exp2(38)-1)>1e-8)
        throw std::invalid_argument("one-level legacy S2C needs L1 at scale2^38");
    Ciphertext result;parallel_.evaluate(input,matrices_,result,keys);
    if(result.level()!=0)throw std::logic_error("one-level legacy S2C did not end at q0");
    return result;
}
std::vector<int> LegacyS2C::rotations()const{return {matrices_.rot_index().begin(),matrices_.rot_index().end()};}
}
