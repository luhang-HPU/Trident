#include "network_ops.h"
#include "poseidon/factory/poseidon_factory.h"
#include <algorithm>
#include <cmath>
#include <set>
#include <stdexcept>
#include <bit>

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

RawDiagonals downsample_repacking(const Layout& layout,unsigned k,unsigned channels,unsigned parity_y) {
    if(parity_y>1 || !channels || 2*channels>layout.channels_per_cipher)
        throw std::invalid_argument("unsupported stride-two parity layout");
    const unsigned n=1U<<(layout.log_n-1);RawDiagonals matrix;
    for(unsigned parity_x=0;parity_x<2;++parity_x)for(unsigned c=0;c<channels;++c)
        for(unsigned y=0;y<layout.h;++y)for(unsigned x=0;x<layout.h;++x) {
            const auto target=layout.slot(parity_x*channels+c,y,x);
            const auto source=legacy_slot(k,2*layout.h,c,2*y+parity_y,2*x+parity_x);
            if(source>=n)throw std::invalid_argument("stride-two source outside ciphertext");
            auto&d=matrix[(source+n-target)%n];if(d.empty())d.resize(n);d[target]=1;
        }
    return matrix;
}
ConvSpec downsample_kernel(const ConvSpec& source,unsigned parity_y) {
    if(parity_y>1 || source.weights.size()!=9*source.input_channels*source.output_channels ||
       source.bias.size()!=source.output_channels)throw std::invalid_argument("invalid stride-two kernel");
    ConvSpec result{2*source.input_channels,source.output_channels,
        std::vector<double>(18*source.input_channels*source.output_channels),source.bias};
    if(parity_y)std::fill(result.bias.begin(),result.bias.end(),0);
    for(unsigned out=0;out<source.output_channels;++out)for(unsigned in=0;in<source.input_channels;++in)
        for(int dy=-1;dy<=1;++dy)for(int dx=-1;dx<=1;++dx) {
            if(unsigned((dy+2)%2)!=parity_y)continue;
            const unsigned parity_x=(dx+2)%2;
            const int yy=(dy-int(parity_y))/2,xx=(dx-int(parity_x))/2;
            result.weights[9*(out*result.input_channels+parity_x*source.input_channels+in)+(yy+1)*3+xx+1]
                +=source.weights[9*(out*source.input_channels+in)+(dy+1)*3+dx+1];
        }
    return result;
}
std::vector<int> downsample_residual_sources(const Layout& layout,unsigned channels) {
    if(channels%2 || 2*channels>layout.channels_per_cipher)throw std::invalid_argument("invalid residual shape");
    std::vector<int> result(layout.channels_per_cipher,-1);
    for(unsigned c=0;c<channels;++c)result[c+channels/2]=c;
    return result;
}

std::pair<RawDiagonals,RawDiagonals> factor_repacking(const Layout& layout,unsigned channels,
        const RawDiagonals& repacking,const RawDiagonals& partial_dft) {
    const unsigned n=1U<<(layout.log_n-1),ell=layout.slice;
    std::vector<int> source(n,-1),local_source(n,-1);
    for(const auto&[rotation,diagonal]:repacking)for(unsigned row=0;row<n;++row) {
        if(diagonal[row]==std::complex<double>{})continue;
        if(diagonal[row]!=std::complex<double>(1,0) || source[row]>=0)
            throw std::invalid_argument("factoring requires a sparse extraction/permutation");
        source[row]=(row+rotation)&(n-1);
    }
    std::vector<unsigned> original_bits;
    const int base=source[layout.slot(0,0,0)];
    if(base<0)throw std::invalid_argument("missing extraction origin");
    for(unsigned dimension=0;dimension<2;++dimension)for(unsigned bit=0;(1U<<bit)<layout.h;++bit) {
        const auto position=layout.slot(0,dimension?1U<<bit:0,dimension?0:1U<<bit);
        if(source[position]<0)throw std::invalid_argument("missing extraction basis");
        const unsigned delta=source[position]^base;
        if(!std::has_single_bit(delta))throw std::invalid_argument("extraction is not a spatial bit permutation");
        original_bits.push_back(std::countr_zero(delta));
    }
    std::vector<int> target_bits(original_bits.size(),-1);std::set<unsigned> occupied;
    for(unsigned i=0;i<original_bits.size();++i)if(original_bits[i]<layout.log_slice) {
        if(!occupied.insert(original_bits[i]).second)throw std::invalid_argument("overlapping spatial source bits");
        target_bits[i]=original_bits[i];
    }
    std::vector<unsigned> available;
    for(unsigned bit=0;bit<layout.log_slice;++bit)if(!occupied.count(bit))available.push_back(bit);
    const unsigned missing=std::count(target_bits.begin(),target_bits.end(),-1);
    if(missing>available.size())throw std::invalid_argument("spatial extraction does not fit");
    unsigned cursor=available.size()-missing;
    for(auto&bit:target_bits)if(bit<0)bit=available[cursor++];
    RawDiagonals coarse,combined;
    for(unsigned c=0;c<channels;++c)for(unsigned y=0;y<layout.h;++y)for(unsigned x=0;x<layout.h;++x) {
        const auto canonical=layout.slot(c,y,x);unsigned offset=0,index=0,expected_source=0;
        for(unsigned dimension=0;dimension<2;++dimension)for(unsigned bit=0;(1U<<bit)<layout.h;++bit,++index) {
            if((dimension?y:x)&(1U<<bit)) {
                offset|=1U<<target_bits[index];expected_source|=1U<<original_bits[index];
            }
        }
        const auto channel_base=source[layout.slot(c,0,0)];
        if(channel_base<0||source[canonical]!=(channel_base^expected_source))
            throw std::invalid_argument("extraction spatial bits differ across channels");
        const unsigned intermediate=c*ell+offset;
        local_source[canonical]=intermediate;
        auto&d=coarse[(source[canonical]+n-intermediate)&(n-1)];
        if(d.empty())d.resize(n);d[intermediate]=1;
    }
    // The local permutation never crosses channel slices. Its composition
    // with S2C1 therefore has at most 2*ell-1 cyclic diagonals, regardless of
    // the number of channels. It also clears every inactive spatial cell.
    for(const auto&[rotation,diagonal]:partial_dft)for(unsigned row=0;row<n;++row) {
        if(diagonal[row]==std::complex<double>{})continue;
        const unsigned canonical=(row+rotation)&(n-1);
        if(local_source[canonical]<0)continue;
        const unsigned intermediate=local_source[canonical];
        if(intermediate/ell!=row/ell)throw std::invalid_argument("partial DFT crosses channel slices");
        auto&d=combined[(intermediate+n-row)&(n-1)];if(d.empty())d.resize(n);
        d[row]+=diagonal[row];
    }
    if(combined.size()>2*ell-1)throw std::logic_error("factored DFT lost channel locality");
    return {std::move(coarse),std::move(combined)};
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
            level,double(params.q()[level].value()),1,params.log_slots());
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
    if(weights.size()!=10*channels || bias.size()!=10 || layout.channels_per_cipher<10)
        throw std::invalid_argument("invalid head weights/capacity");
    evaluator_=PoseidonFactory::get_instance()->create_ckks_evaluator(context_);
    const auto&params=*context.parameters_literal();const auto ids=context.crt_context()->parms_id_map();
    const unsigned log_width=layout.log_slice/2;
    for(unsigned bit=0;(1U<<bit)<layout.h;++bit) {
        pool_rotations_.push_back(1U<<(layout.log_slice-1-bit));
        pool_rotations_.push_back(1U<<(log_width-1-bit));
    }
    RawDiagonals diagonal;
    const unsigned n=1U<<params.log_slots();
    for(unsigned o=0;o<10;++o)for(unsigned i=0;i<channels;++i) {
        // Keep class o at the beginning of channel slice o. This preserves
        // slice-granular diagonals (64 rather than 640 in the real network).
        // Densifying ten scalars is unnecessary: the final decoder reads them.
        auto&d=diagonal[((i+layout.channels_per_cipher-o)%layout.channels_per_cipher)*slice_];
        if(d.empty())d.resize(n);d[o*slice_]=weights[o*channels+i]*40.0/(layout.h*layout.h);
    }
    fc_.data().resize(1);fc_.set_step(1);
    gen_linear_transform_bsgs(fc_.data()[0],fc_.rot_index(),encoder,diagonal,3,
        double(params.q()[3].value()),1,params.log_slots(),slice_*(layout.channels_per_cipher>=64?8:4));
    std::vector<double> offsets(n);for(unsigned o=0;o<10;++o)offsets[o*slice_]=bias[o];
    encoder.encode(offsets,ids.at(2),std::exp2(38),bias_);
}
Ciphertext CinSHead::evaluate(const Ciphertext& input,const GaloisKeys& keys) {
    if(input.level()!=3)throw std::invalid_argument("CinS head needs L3");
    Ciphertext sum=input;
    // Each channel's anchor sees exactly h*h valid cells. Inactive D31(0)
    // values are never included; no approximation or bias correction is used.
    for(unsigned step:pool_rotations_) {
        Ciphertext rotated;evaluator_->rotate(sum,rotated,step,keys);evaluator_->add(sum,rotated,sum);
    }
    Ciphertext output;parallel_.evaluate(sum,fc_,output,keys);evaluator_->add_plain(output,bias_,output);
    if(output.level()!=2)throw std::runtime_error("CinS head must end at L2");
    return output;
}
std::vector<int> CinSHead::rotations() const {
    std::set<int> result(fc_.rot_index().begin(),fc_.rot_index().end());
    result.insert(pool_rotations_.begin(),pool_rotations_.end());return {result.begin(),result.end()};
}
}
