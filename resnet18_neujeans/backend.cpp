#include "backend.h"
#include "poseidon/factory/poseidon_factory.h"
#include "encrypted_inference_timer.h"
#include <chrono>
#include <cmath>
#include <set>

namespace trident::neujeans18 {
using namespace poseidon;
namespace {
void require(bool value,const char* message) { if(!value)throw std::invalid_argument(message); }
unsigned reverse(unsigned x,unsigned bits) {
    unsigned result=0;while(bits--){result=2*result+(x&1);x>>=1;}return result;
}
double seconds(std::chrono::steady_clock::time_point start) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count();
}
}
RawDiagonals legacy_bridge(const Layout& l,unsigned channels,unsigned k,unsigned pages) {
    const unsigned n=1U<<(l.log_n-1),page=l.h*l.h*k*k;
    require(channels<=l.channels_per_cipher && page*pages<=n && channels<=k*k*pages,"legacy bridge capacity mismatch");
    RawDiagonals raw;
    for(unsigned c=0;c<channels;++c)for(unsigned y=0;y<l.h;++y)for(unsigned x=0;x<l.h;++x) {
        const unsigned local=c%(k*k);
        const unsigned source=(c/(k*k))*page+(y*k+local/k)*(l.h*k)+x*k+local%k;
        const unsigned target=l.slot(c,y,x);
        auto&d=raw[(source+n-target)&(n-1)];if(d.empty())d.resize(n);d[target]=1;
    }
    return raw;
}
ConvSpec folded_spec(const ModelWeights&w,unsigned i,unsigned ci,unsigned co) {
    ConvSpec s{ci,co,w.conv_weight.at(i),std::vector<double>(co)};
    require(s.weights.size()==9*ci*co,"unexpected model convolution shape");
    for(unsigned c=0;c<co;++c) {
        const double gain=w.bn_weight.at(i).at(c)/std::sqrt(w.bn_running_var.at(i).at(c)+kBatchNormEpsilon);
        for(unsigned j=0;j<ci*9;++j)s.weights[c*ci*9+j]*=gain;
        s.bias[c]=(w.bn_bias.at(i).at(c)-w.bn_running_mean.at(i).at(c)*gain)/kResNet18Boundary;
    }
    return s;
}
PoolHead::PoolHead(const PoseidonContext& context,CKKSEncoder& encoder,Layout layout,unsigned channels,unsigned workers)
    : context_(context),layout_(layout),parallel_(context,workers) {
    const auto& params=*context.parameters_literal();const unsigned n=1U<<(layout.log_n-1);
    require(channels<=layout.channels_per_cipher,"pool channel overflow");
    encoder.encode(layout.mask(channels),context.crt_context()->parms_id_map().at(4),
                   double(params.q()[4].value()),mask_);
    RawDiagonals raw;
    for(unsigned c=0;c<channels;++c) {
        const unsigned source=c*layout.slice,target=c;
        auto& d=raw[(source+n-target)&(n-1)];if(d.empty())d.resize(n);
        d[target]=kResNet18Boundary/double(layout.h*layout.h);
    }
    compress_.set_step(1);compress_.data().resize(1);
    gen_linear_transform_bsgs(compress_.data()[0],compress_.rot_index(),encoder,raw,3,
        double(params.q()[3].value()),1,layout.log_n-1,128);
}
Ciphertext PoolHead::evaluate(const Ciphertext& input,const GaloisKeys& keys) const {
    require(input.level()==4 && std::abs(input.scale()/std::exp2(35)-1)<1e-8,"pool input level/scale mismatch");
    auto context=context_;auto evaluator=PoseidonFactory::get_instance()->create_ckks_evaluator(context);
    Ciphertext sum;evaluator->multiply_plain(input,mask_,sum);
    evaluator->rescale_dynamic(sum,sum,input.scale());
    // At each slice start, these rotations sum exactly all slice slots.
    // The mask has removed D31(0) and all other inactive-cell values.
    for(unsigned step=1;step<layout_.slice;step*=2) {
        Ciphertext r;evaluator->rotate(sum,r,int(step),keys);evaluator->add(sum,r,sum);
    }
    Ciphertext output;parallel_.evaluate(sum,compress_,output,keys);
    require(output.level()==2,"pool did not consume exactly two levels");
    return output;
}
std::vector<int> PoolHead::rotations() const {
    std::set<int>s(compress_.rot_index().begin(),compress_.rot_index().end());
    for(unsigned step=1;step<layout_.slice;step*=2)s.insert(step);
    return {s.begin(),s.end()};
}
LastBlock::LastBlock(PoseidonRuntime&r,const ModelWeights&w,const FunctionalReluProfile&profile,unsigned workers)
    : runtime_(r),layout_(r.context.parameters_literal()->log_n(),7) {
    require(layout_.log_n==16 && r.slot_count==32768,"first NeuJeans18 version requires N65536");
    const auto& a=profile.at("layer4.block1.relu1");
    const auto& b=profile.at("layer4.block1.output_relu");
    const double ratio=(b.fit->phase/b.bound)/(a.fit->phase/a.bound);
    first_=std::make_unique<ConvS2C>(r.context,r.encoder,layout_,folded_spec(w,15,512,512),a.fit->phase,a.bound,
        workers,0,true,legacy_bridge(layout_,512,16,2),std::vector<int>{},ratio);
    second_=std::make_unique<ConvS2C>(r.context,r.encoder,layout_,folded_spec(w,16,512,512),b.fit->phase,b.bound,workers);
    FunctionalBootstrapPlan plan;plan.bound=a.bound;
    const auto carrier=resnet18_root().parent_path()/"resnet20/functional_params/carrier_k12_d31.txt";
    first_tail_=std::make_unique<BootstrapTail>(r.context,r.encoder,plan,*a.fit,carrier,r.encapsulation,layout_,512,workers);
    plan.bound=b.bound;
    second_tail_=std::make_unique<BootstrapTail>(r.context,r.encoder,plan,*b.fit,carrier,r.encapsulation,layout_,512,workers);
    head_=std::make_unique<PoolHead>(r.context,r.encoder,layout_,512,workers);
}
Ciphertext LastBlock::evaluate(const Ciphertext& input,std::ostream& log,const Observe& observer) const {
    resnet18_timing::ScopedEncryptedInferenceOperation scope;
    auto observe=[&](const char* stage,const Ciphertext& x){if(observer)observer(stage,x);};
    auto start=std::chrono::steady_clock::now();
    require(input.level()==4,"last block input must be L4");
    Ciphertext x=input,skip;runtime_.evaluator->drop_modulus(x,x,3);
    auto q0=first_->evaluate(x,runtime_.galois_keys,&skip);observe("conv1_q0",q0);observe("skip_q0",skip);
    log<<"neujeans18 conv1+S2C: L3->L0, seconds="<<seconds(start)<<'\n';
    start=std::chrono::steady_clock::now();
    x=first_tail_->evaluate(q0,runtime_.relin_keys,runtime_.galois_keys);observe("relu1",x);
    log<<"neujeans18 relu1 tail: L0->L4, seconds="<<seconds(start)<<'\n';
    start=std::chrono::steady_clock::now();runtime_.evaluator->drop_modulus(x,x,3);
    q0=second_->evaluate(x,runtime_.galois_keys);runtime_.evaluator->add(q0,skip,q0);observe("add_q0",q0);
    log<<"neujeans18 conv2+S2C+residual: L3->L0, seconds="<<seconds(start)<<'\n';
    start=std::chrono::steady_clock::now();
    x=second_tail_->evaluate(q0,runtime_.relin_keys,runtime_.galois_keys);observe("output",x);
    log<<"neujeans18 output tail: L0->L4, seconds="<<seconds(start)<<'\n';
    start=std::chrono::steady_clock::now();auto pooled=head_->evaluate(x,runtime_.galois_keys);observe("pooled",pooled);
    log<<"neujeans18 GAP+compress: L4->L2, seconds="<<seconds(start)<<'\n';log.flush();
    return pooled;
}
std::vector<int> LastBlock::rotations() const {
    std::set<int>s{0};
    auto add=[&](auto&op){auto r=op->rotations();s.insert(r.begin(),r.end());};
    add(first_);add(second_);add(first_tail_);add(second_tail_);add(head_);return{s.begin(),s.end()};
}
}
