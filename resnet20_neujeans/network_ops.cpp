#include "network_ops.h"
#include "poseidon/factory/poseidon_factory.h"
#include <algorithm>
#include <cmath>
#include <set>
#include <stdexcept>

namespace trident::neujeans {
using namespace poseidon;
std::size_t legacy_slot(unsigned k,unsigned h,unsigned c,unsigned y,unsigned x) {
    return k*k*h*h*(c/(k*k))+k*h*(k*y+(c%(k*k))/k)+k*x+c%k;
}
RawDiagonals repacking_matrix(const Layout& layout,unsigned k,unsigned ci,bool downsample) {
    const unsigned n=1U<<(layout.log_n-1),co=downsample?2*ci:ci;
    if(co>layout.channels_per_cipher || !k || (downsample && ci%2))
        throw std::invalid_argument("unsupported legacy/CinS bridge shape");
    RawDiagonals matrix;
    for(unsigned c=0;c<ci;++c)for(unsigned y=0;y<layout.h;++y)for(unsigned x=0;x<layout.h;++x) {
        const auto target=layout.slot(downsample?c+ci/2:c,y,x);
        const auto source=legacy_slot(k,downsample?2*layout.h:layout.h,c,
                                      downsample?2*y:y,downsample?2*x:x);
        if(source>=n)throw std::invalid_argument("bridge source outside ciphertext");
        auto& diagonal=matrix[(source+n-target)%n];
        if(diagonal.empty())diagonal.resize(n);
        diagonal[target]=1;
    }
    return matrix;
}

SkipS2C::SkipS2C(const PoseidonContext& context,CKKSEncoder& encoder,Layout layout,
        unsigned channels,double phase,unsigned threads,bool legacy_downsample)
    : parallel_(context,threads),context_(context),input_level_(legacy_downsample?3:2) {
    const auto& params=*context.parameters_literal();
    HomomorphicDFTMatrixLiteral literal(decode,params.log_n(),params.log_slots(),2,{1,1},true,1,false,1);
    auto raw=literal.gen_matrices();
    const double gain=double(params.q().front().value())/std::exp2(38)*phase;
    for(auto& [r,d]:raw.back())for(auto&v:d)v*=gain;
    if(legacy_downsample) {
        raw.insert(raw.begin(),repacking_matrix(layout,2,channels/2,true));
    } else {
        const auto mask=layout.mask(channels);const unsigned n=mask.size();
        for(auto&[r,d]:raw.front())for(unsigned row=0;row<n;++row)d[row]*=mask[(row+r)&(n-1)];
    }
    matrices_.set_step(1);matrices_.data().resize(raw.size());
    for(unsigned j=0;j<raw.size();++j) {
        const unsigned level=input_level_-j;
        gen_linear_transform_bsgs(matrices_.data()[j],matrices_.rot_index(),encoder,raw[j],
            level,double(params.q()[level].value()),1,params.log_slots(),std::min(128U,1U<<params.log_slots()));
    }
}
Ciphertext SkipS2C::evaluate(const Ciphertext& input,const GaloisKeys& keys) const {
    if(input.level()<input_level_ || std::abs(input.scale()/std::exp2(38)-1)>1e-8)
        throw std::invalid_argument("invalid residual S2C level/scale");
    auto local=context_;auto evaluator=PoseidonFactory::get_instance()->create_ckks_evaluator(local);
    Ciphertext aligned=input,result;evaluator->drop_modulus(aligned,aligned,input_level_);
    parallel_.evaluate(aligned,matrices_,result,keys);
    if(result.level()!=0)throw std::runtime_error("residual S2C must end at q0");
    return result;
}
std::vector<int> SkipS2C::rotations() const {return {matrices_.rot_index().begin(),matrices_.rot_index().end()};}

CinSHead::CinSHead(const PoseidonContext& context,CKKSEncoder& encoder,Layout layout,unsigned channels,
        const std::vector<double>& weights,const std::vector<double>& bias,unsigned threads)
    : context_(context),parallel_(context,threads),slice_(layout.slice) {
    if(weights.size()!=10*channels || bias.size()!=10)throw std::invalid_argument("invalid head weights");
    evaluator_=PoseidonFactory::get_instance()->create_ckks_evaluator(context_);
    const auto&params=*context.parameters_literal();const auto ids=context.crt_context()->parms_id_map();
    auto mask=layout.mask(channels);for(auto&v:mask)v*=40.0/(layout.h*layout.h);
    encoder.encode(mask,ids.at(3),double(params.q()[3].value()),pool_mask_);
    RawDiagonals diagonal;
    const unsigned n=1U<<params.log_slots();
    for(unsigned o=0;o<10;++o)for(unsigned i=0;i<channels;++i) {
        auto&d=diagonal[(i*slice_+n-o)%n];if(d.empty())d.resize(n);d[o]=weights[o*channels+i];
    }
    fc_.data().resize(1);fc_.set_step(1);
    gen_linear_transform_bsgs(fc_.data()[0],fc_.rot_index(),encoder,diagonal,2,
        double(params.q()[2].value()),1,params.log_slots(),std::min(128U,n));
    std::vector<double> offsets(n);std::copy(bias.begin(),bias.end(),offsets.begin());
    encoder.encode(offsets,ids.at(1),std::exp2(38),bias_);
}
Ciphertext CinSHead::evaluate(const Ciphertext& input,const GaloisKeys& keys) {
    if(input.level()!=3)throw std::invalid_argument("CinS head needs L3");
    Ciphertext sum;evaluator_->multiply_plain(input,pool_mask_,sum);
    evaluator_->rescale_dynamic(sum,sum,std::exp2(38));
    for(unsigned step=1;step<slice_;step*=2) {
        Ciphertext rotated;evaluator_->rotate(sum,rotated,step,keys);evaluator_->add(sum,rotated,sum);
    }
    Ciphertext output;parallel_.evaluate(sum,fc_,output,keys);evaluator_->add_plain(output,bias_,output);
    if(output.level()!=1)throw std::runtime_error("CinS head must end at L1");
    return output;
}
std::vector<int> CinSHead::rotations() const {
    std::set<int> result(fc_.rot_index().begin(),fc_.rot_index().end());
    for(unsigned s=1;s<slice_;s*=2)result.insert(s);return {result.begin(),result.end()};
}
}
