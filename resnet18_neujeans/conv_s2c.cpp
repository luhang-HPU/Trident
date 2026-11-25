#include "conv_s2c.h"

#include "poseidon/advance/bootstrapper.h"
#include "poseidon/factory/poseidon_factory.h"
#include <algorithm>
#include <cmath>
#include <fstream>
#include <map>
#include <set>
#include <stdexcept>

namespace trident::neujeans18 {
using namespace poseidon;
using Complex = std::complex<double>;
using Diagonals = std::map<int, std::vector<Complex>>;
namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::invalid_argument(message);
}
unsigned reverse(unsigned x, unsigned bits) {
    unsigned result = 0;
    while (bits--) { result = 2 * result + (x & 1); x >>= 1; }
    return result;
}
// Same pow5 butterfly convention as Poseidon's decode, bit_reversed=false.
// On bit-reversed coefficients this evaluates the algebra Y^slice=i.
void forward(std::vector<Complex>& x) {
    const auto n = x.size();
    for (std::size_t m = 2; m <= n; m *= 2) {
        unsigned power5 = 1;
        for (std::size_t j = 0; j < m / 2; ++j) {
            const auto root = std::polar(1.0, 2 * std::acos(-1.0) * power5 / (4 * m));
            for (std::size_t start = 0; start < n; start += m) {
                const auto a = x[start+j], b = root * x[start+j+m/2];
                x[start+j] = a + b;
                x[start+j+m/2] = a - b;
            }
            power5 = (power5 * 5) & (4 * m - 1);
        }
    }
}
void check(const Ciphertext& x, unsigned level, double scale) {
    require(x.is_valid() && x.size() == 2 && x.is_ntt_form() && x.level() == level &&
            std::isfinite(x.scale()) && std::abs(x.scale()/scale-1) < 1e-8,
            "NeuJeans ciphertext level/scale mismatch");
}
// Factor a legacy 7x7 extraction through a channel-local permutation. Unlike
// the ResNet20 bridge, the old row stride need not be a power of two.
std::pair<Diagonals,Diagonals> factor_bridge(const Layout& layout,
        const Diagonals& bridge,const Diagonals& partial) {
    require(layout.h==7 && layout.slice==64,"factorization requires the 7x7/8x8 layout");
    const unsigned n=1U<<(layout.log_n-1),ell=layout.slice;
    std::vector<int> source(n,-1),local(n,-1);
    for(const auto&[r,d]:bridge)for(unsigned row=0;row<n;++row)if(d[row]!=Complex{}) {
        require(d[row]==Complex(1,0) && source[row]<0,"bridge is not a sparse extraction");
        source[row]=(row+r)&(n-1);
    }
    // x bits 0,1 retain old strides 16,32; all six local bits are unique.
    constexpr unsigned xb[3]={4,5,0},yb[3]={2,1,3};
    Diagonals coarse,combined;
    for(unsigned c=0;c<layout.channels_per_cipher;++c)for(unsigned y=0;y<7;++y)for(unsigned x=0;x<7;++x) {
        const unsigned canonical=layout.slot(c,y,x);if(source[canonical]<0)continue;
        unsigned offset=0;for(unsigned bit=0;bit<3;++bit) {
            offset|=((x>>bit)&1)<<xb[bit];offset|=((y>>bit)&1)<<yb[bit];
        }
        const unsigned target=c*ell+offset;local[canonical]=target;
        auto&d=coarse[(unsigned(source[canonical])+n-target)&(n-1)];if(d.empty())d.resize(n);d[target]=1;
    }
    for(const auto&[r,d]:partial)for(unsigned row=0;row<n;++row)if(d[row]!=Complex{}) {
        const unsigned canonical=(row+r)&(n-1);if(local[canonical]<0)continue;
        const unsigned input=unsigned(local[canonical]);
        require(input/ell==row/ell,"local bridge crosses channel slices");
        auto&v=combined[(input+n-row)&(n-1)];if(v.empty())v.resize(n);v[row]+=d[row];
    }
    require(combined.size()<=2*ell-1,"local bridge became dense");
    if(layout.log_n<=10) {
        std::vector<Complex> v(n);for(unsigned j=0;j<n;++j)v[j]=.01*std::sin(j*.17);
        auto apply=[&](const Diagonals& a,const std::vector<Complex>& x){std::vector<Complex> y(n);
            for(const auto&[r,d]:a)for(unsigned j=0;j<n;++j)y[j]+=d[j]*x[(j+r)&(n-1)];return y;};
        auto reference=apply(partial,apply(bridge,v));auto factored=apply(combined,apply(coarse,v));
        double error=0;for(unsigned j=0;j<n;++j)error=std::max(error,std::abs(reference[j]-factored[j]));
        std::cout<<"bridge_matrix_equivalence_error="<<error<<std::endl;
        require(error<1e-10,"factored bridge matrix mismatch");
    }
    std::cout<<"neujeans18_bridge: original_diagonals="<<bridge.size()
        <<" coarse_diagonals="<<coarse.size()<<" merged_partial_diagonals="<<combined.size()<<std::endl;
    return {std::move(coarse),std::move(combined)};
}
}

Layout::Layout(unsigned logn, unsigned height) : log_n(logn), h(height) {
    require(logn >= 8 && logn <= 16 && height >= 2 && height <= 56,
            "unsupported NeuJeans ring/image size");
    padded_width = 1;
    while (padded_width < h + 1) padded_width *= 2;
    slice = padded_width * padded_width;
    log_slice = 0;
    while ((1U << log_slice) < slice) ++log_slice;
    require(log_slice < log_n-1, "CinS needs at least two channel slices");
    channels_per_cipher = (1U << (log_n-1)) / slice;
}
std::size_t Layout::slot(unsigned c, unsigned y, unsigned x) const {
    require(c < channels_per_cipher && y < h && x < h, "CinS index out of range");
    // Place valid cells at the top-left power-of-two subrectangle. Wrapped
    // negative convolution offsets land in the zero bottom/right halo. This
    // also makes exact spatial pooling a sum over a subset of index bits.
    return c * slice + reverse(y*padded_width+x, log_slice);
}
std::vector<Complex> Layout::pack(const std::vector<double>& values, unsigned channels) const {
    require(channels && channels <= channels_per_cipher && values.size() == channels*h*h,
            "CinS tensor does not fit one ciphertext");
    std::vector<Complex> out(1U << (log_n-1));
    for (unsigned c=0;c<channels;++c) for(unsigned y=0;y<h;++y) for(unsigned x=0;x<h;++x) {
        const auto value = values[(c*h+y)*h+x];
        require(std::isfinite(value), "nonfinite CinS input");
        out[slot(c,y,x)] = value;
    }
    return out;
}
std::vector<double> Layout::unpack(const std::vector<Complex>& slots, unsigned channels) const {
    require(channels && channels <= channels_per_cipher && slots.size() == (1U << (log_n-1)),
            "invalid CinS output layout");
    std::vector<double> out(channels*h*h);
    for(unsigned c=0;c<channels;++c) for(unsigned y=0;y<h;++y) for(unsigned x=0;x<h;++x)
        out[(c*h+y)*h+x] = slots[slot(c,y,x)].real();
    return out;
}
std::vector<double> Layout::mask(unsigned channels) const {
    std::vector<double> result(1U << (log_n-1));
    require(channels && channels <= channels_per_cipher, "invalid CinS mask channels");
    for(unsigned c=0;c<channels;++c) for(unsigned y=0;y<h;++y) for(unsigned x=0;x<h;++x)
        result[slot(c,y,x)] = 1;
    return result;
}

ConvS2C::ConvS2C(const PoseidonContext& context, CKKSEncoder& encoder,
        Layout layout, ConvSpec spec, double phase, double bound, unsigned threads,unsigned legacy_input_k,
        bool prepare_residual, RawDiagonals repack_override, std::vector<int> residual_sources,double residual_gain_ratio)
    : context_(context), layout_(layout), spec_(std::move(spec)),
      scale_(std::exp2(35)), parallel_(context, threads) {
    const auto& params = *context.parameters_literal();
    require(params.log_n() == layout.log_n && params.log_slots() == layout.log_n-1 &&
            params.q().size() == 20, "NeuJeans requires the Q20 context");
    require(spec_.input_channels && spec_.input_channels <= layout.channels_per_cipher &&
            spec_.output_channels && spec_.output_channels <= layout.channels_per_cipher &&
            spec_.weights.size() == 9*spec_.input_channels*spec_.output_channels &&
            spec_.bias.size() == spec_.output_channels, "invalid NeuJeans convolution shape");
    for(auto w:spec_.weights) require(std::isfinite(w), "nonfinite convolution weight");
    for(auto b:spec_.bias) require(std::isfinite(b), "nonfinite convolution bias");
    require(std::isfinite(phase) && phase>0 && phase<.5 && std::isfinite(bound) && bound>0,
            "invalid functional phase/bound");
    gain_ = double(params.q().front().value()) / scale_ * phase / bound;
    const auto n = 1U << params.log_slots(), ell = layout.slice, c = layout.channels_per_cipher;
    const unsigned first = layout.log_slice / 2, second = layout.log_slice - first;
    const bool repack=legacy_input_k || !repack_override.empty();
    const std::vector<unsigned> groups=repack
        ? std::vector<unsigned>{layout.log_slice,params.log_slots()-layout.log_slice}
        : std::vector<unsigned>{first,second,params.log_slots()-layout.log_slice};
    HomomorphicDFTMatrixLiteral literal(decode, params.log_n(), params.log_slots(), repack?2:3,
        std::vector<unsigned>(groups.size(),1), true, 1.0, false, 1, groups);
    auto raw = literal.gen_matrices();
    if(!repack_override.empty())raw.insert(raw.begin(),std::move(repack_override));
    require(legacy_input_k==0,"use an explicit ResNet18 layout bridge");
    if(repack) {
        auto factored=factor_bridge(layout,raw[0],raw[1]);
        raw[0]=std::move(factored.first);raw[1]=std::move(factored.second);
    }
    const auto input_mask = layout.mask(spec_.input_channels);
    // Erase padding/dummy values left by D31(0)!=0 in an earlier layer, using
    // the first existing partial-DFT matrix rather than an extra HE multiply.
    if(!repack)for(auto& [rotation, diagonal]:raw[0]) for(unsigned row=0;row<n;++row)
        diagonal[row] *= input_mask[(row+rotation)&(n-1)];

    Diagonals kernels;
    for(unsigned out=0;out<spec_.output_channels;++out) for(unsigned in=0;in<spec_.input_channels;++in) {
        std::vector<Complex> kernel(ell);
        for(int dy=-1;dy<=1;++dy) for(int dx=-1;dx<=1;++dx) {
            int offset = -(dy*int(layout.padded_width)+dx);
            // Negative displacement wraps in Y^ell=i. Using -1 here would
            // implement the wrong algebra and corrupt convolution boundaries.
            const auto factor = offset<0 ? Complex(0,-1) : Complex(1,0);
            unsigned index = (offset+int(ell))%ell;
            kernel[reverse(index,layout.log_slice)] += factor *
                spec_.weights[9*(out*spec_.input_channels+in)+3*(dy+1)+dx+1];
        }
        forward(kernel);
        const unsigned rotation = ((in+c-out)%c)*ell;
        auto& diagonal = kernels[rotation];
        if(diagonal.empty()) diagonal.resize(n);
        std::copy(kernel.begin(),kernel.end(),diagonal.begin()+out*ell);
    }
    // F2 and K both have only channel-stride diagonals. Their product has at
    // most C diagonals, independent of the number of spatial kernel taps.
    Diagonals merged;
    for(const auto& [r,a]:raw[2]) for(const auto& [t,b]:kernels) {
        require(r%ell == 0 && t%ell == 0, "CinS fusion lost slice granularity");
        auto& d = merged[(r+t)&(n-1)];
        if(d.empty()) d.resize(n);
        for(unsigned row=0;row<n;++row) d[row] += a[row]*b[(row+r)&(n-1)]*gain_;
    }
    for(auto it=merged.begin();it!=merged.end();) {
        if(std::all_of(it->second.begin(),it->second.end(),[](auto v){return v==Complex{};})) it=merged.erase(it);
        else ++it;
    }
    require(!merged.empty() && merged.size()<=c, "invalid fused CinS matrix");
    merged_diagonals_ = merged.size();
    std::cout<<"neujeans18_conv_prepare: channels="<<spec_.input_channels<<"->"<<spec_.output_channels
        <<" prefix_diagonals="<<raw[0].size()<<'/'<<raw[1].size()
        <<" merged_diagonals="<<merged.size()<<std::endl;
    matrices_.data().resize(3); matrices_.set_step(1);
    for(unsigned j=0;j<2;++j)
        gen_linear_transform_bsgs(matrices_.data()[j],matrices_.rot_index(),encoder,raw[j],
            3-j,double(params.q()[3-j].value()),1,params.log_slots());
    unsigned baby_channels=1;
    while(baby_channels*baby_channels<c) baby_channels*=2;
    gen_linear_transform_bsgs(matrices_.data()[2],matrices_.rot_index(),encoder,merged,
        1,double(params.q()[1].value()),1,params.log_slots(),ell*baby_channels);
    if(std::getenv("RESNET20_PLAN_TRACE"))for(const auto&m:matrices_.data()) {
        const auto[index,giants,babies]=bsgs_index(m.plain_vec,n,m.n1);
        std::cout<<"conv_matrix level="<<m.level<<" n1="<<m.n1<<" diagonals="<<m.plain_vec.size()
            <<" baby_rotations="<<std::count_if(babies.begin(),babies.end(),[](int x){return x!=0;})
            <<" giant_rotations="<<std::count_if(giants.begin(),giants.end(),[](int x){return x!=0;})<<'\n';
    }
    if(prepare_residual) {
        require(spec_.input_channels==spec_.output_channels,"shared residual needs equal channels");
        // Preserve the common partial DFT at L1. Only the remaining channel
        // butterfly is needed for the identity, instead of a second full S2C.
        prefix_.set_step(1);convolution_tail_.set_step(1);residual_tail_.set_step(1);
        // MatrixPlain has no move constructor. Swapping its map nodes keeps
        // encoded Plaintext objects alive at stable addresses without copies.
        auto transfer=[](MatrixPlain& to,MatrixPlain& from) {
            to.log_slots=from.log_slots;to.n1=from.n1;to.level=from.level;to.scale=from.scale;
            to.plain_vec.swap(from.plain_vec);to.rot_index.swap(from.rot_index);
        };
        prefix_.data().resize(2);convolution_tail_.data().resize(1);
        for(unsigned j=0;j<2;++j)transfer(prefix_.data()[j],matrices_.data()[j]);
        transfer(convolution_tail_.data()[0],matrices_.data().back());
        auto residual=raw[2];
        if(!residual_sources.empty()) {
            require(residual_sources.size()==c,"invalid residual channel map size");
            for(auto source:residual_sources)require(source>=-1&&source<int(spec_.input_channels),"invalid residual source");
            residual.clear();
            // F2 * channel selection/padding. The channel map commutes with
            // the within-channel partial DFT, so no extra level is required.
            for(const auto&[r,d]:raw[2])for(unsigned row=0;row<n;++row) {
                const unsigned intermediate=(row+r)&(n-1);
                const int source=residual_sources[intermediate/ell];
                if(source<0 || d[row]==Complex{})continue;
                const unsigned rotation=(source*ell+intermediate%ell+n-row)&(n-1);
                auto&target=residual[rotation];if(target.empty())target.resize(n);
                target[row]+=d[row];
            }
        }
        for(auto&[r,d]:residual)for(auto&v:d)v*=gain_*residual_gain_ratio;
        residual_tail_.data().resize(1);
        gen_linear_transform_bsgs(residual_tail_.data()[0],residual_tail_.rot_index(),encoder,residual,
            1,double(params.q()[1].value()),1,params.log_slots(),ell*baby_channels);
    }

    std::vector<double> bias_values(spec_.output_channels*layout.h*layout.h);
    for(unsigned channel=0;channel<spec_.output_channels;++channel)
        std::fill_n(bias_values.begin()+channel*layout.h*layout.h,layout.h*layout.h,spec_.bias[channel]);
    auto encoded_bias = coefficient_reference(bias_values);
    Plaintext high;
    // Encoding at L1 avoids the encoder's scale<q0 guard. Restricting its RNS
    // limbs to q0 is an exact plaintext modulus drop, without rescaling.
    encoder.encode(encoded_bias,context.crt_context()->parms_id_map().at(1),scale_,high);
    bias_.resize(context,context.crt_context()->parms_id_map().at(0),2*n);
    std::copy_n(high.data(),2*n,bias_.data()); bias_.scale()=scale_;
}
std::vector<Complex> ConvS2C::coefficient_reference(const std::vector<double>& output) const {
    auto value = layout_.pack(output,spec_.output_channels);
    forward(value);
    for(auto& v:value) v*=gain_;
    return value;
}
Ciphertext ConvS2C::evaluate(const Ciphertext& input, const GaloisKeys& keys,Ciphertext* residual,
        const FunctionalObserver& observer) const {
    check(input,3,scale_);
    require(context_.crt_context()->get_context_data(input.parms_id())!=nullptr,"input context mismatch");
    Ciphertext output;
    if(!residual_tail_.data().empty()) {
        Ciphertext partial;
        if(observer) {
            partial=input;
            for(const auto&matrix:prefix_.data()) {
                LinearMatrixGroup one;one.set_step(1);one.data().push_back(matrix);
                parallel_.evaluate(partial,one,partial,keys);observer("prefix_L"+std::to_string(partial.level()),partial);
            }
        } else parallel_.evaluate(input,prefix_,partial,keys);
        if(residual)parallel_.evaluate(partial,residual_tail_,*residual,keys);
        parallel_.evaluate(partial,convolution_tail_,output,keys);
        if(residual)check(*residual,0,scale_);
    } else {
        require(!residual,"residual sharing was not prepared");
        parallel_.evaluate(input,matrices_,output,keys);
    }
    auto local_context = context_;
    // add_plain is independent of the private workers used by ParallelDft.
    // Construct through the CPU factory, as in the unchanged baseline.
    auto evaluator=PoseidonFactory::get_instance()->create_ckks_evaluator(local_context);
    evaluator->add_plain(output,bias_,output);
    check(output,0,scale_);
    return output;
}
std::vector<int> ConvS2C::rotations() const {
    std::set<int> result(matrices_.rot_index().begin(),matrices_.rot_index().end());
    result.insert(residual_tail_.rot_index().begin(),residual_tail_.rot_index().end());
    return {result.begin(),result.end()};
}

BootstrapTail::BootstrapTail(const PoseidonContext& context, CKKSEncoder& encoder,
        FunctionalBootstrapPlan plan, FrozenRelu fit, const std::filesystem::path& file,
        std::shared_ptr<const SparseEncapsulation> encapsulation, Layout layout,
        unsigned channels, unsigned threads)
    : context_(context), encoder_(encoder), plan_(plan), encapsulation_(std::move(encapsulation)),
      parallel_(context,threads) {
    plan_.validate();
    require(bool(encapsulation_) && fit.cosine.size()==31 && fit.sine.size()==31,"invalid bootstrap tail");
    const auto& params = *context.parameters_literal();
    require(params.log_n()==layout.log_n,"bootstrap tail layout mismatch");
    HomomorphicDFTMatrixLiteral literal(encode,params.log_n(),params.log_slots(),plan.max_level(),
        {1,1},true,1.0/plan.carrier_bound,false,1);
    auto matrices = literal.gen_matrices();
    const auto valid = layout.mask(channels);
    // Zero-padding artifacts must be removed BEFORE the nonlinear polynomial.
    // Binary row selection preserves the integral ModRaise offsets.
    for(auto& [r,d]:matrices.back()) for(std::size_t row=0;row<d.size();++row) d[row]*=valid[row];
    cts_.data().resize(2); cts_.set_step(1);
    const double q0=double(params.q().front().value());
    for(unsigned j=0;j<2;++j) {
        for(auto& [r,d]:matrices[j]) for(auto& v:d) v*=std::sqrt(plan.bootstrap_scale()/q0);
        const unsigned level=plan.max_level()-j;
        gen_linear_transform_bsgs(cts_.data()[j],cts_.rot_index(),encoder,matrices[j],level,
            double(params.q()[level].value()),1,params.log_slots());
    }
    std::ifstream stream(file); std::string magic; unsigned k,doubles,degree;
    require(bool(stream>>magic>>k>>doubles>>degree) && magic=="COMPLEX_CARRIER_V1" &&
        k==12 && doubles==3 && degree==31,"invalid carrier coefficients");
    carrier_.data().resize(32);
    for(auto& v:carrier_.data()) {double re,im;require(bool(stream>>re>>im),"truncated carrier");v={re,im};}
    carrier_.data().resize(plan.carrier_degree+1);
    carrier_.basis_type()=Chebyshev;carrier_.max_degree()=plan.carrier_degree;
    carrier_.lead()=carrier_.is_even()=carrier_.is_odd()=true;
    harmonic_.basis_type()=Monomial;harmonic_.max_degree()=31;
    harmonic_.lead()=harmonic_.is_even()=harmonic_.is_odd()=true;
    harmonic_.data().resize(32);harmonic_[0]=fit.constant*plan.bound/2;
    for(unsigned j=1;j<=31;++j) harmonic_[j]=Complex(fit.cosine[j-1],-fit.sine[j-1])*(plan.bound/2);
}
Ciphertext BootstrapTail::evaluate(const Ciphertext& input,const RelinKeys& relin,const GaloisKeys& keys) const {
    check(input,0,plan_.application_scale);
    Ciphertext value=encapsulation_->to_ephemeral(input), raised;
    auto local_context=context_;
    auto evaluator=PoseidonFactory::get_instance()->create_ckks_evaluator(local_context);
    Bootstrapper bootstrap(context_,*evaluator,encoder_,context_.parameters_literal()->log_slots(),
        plan_.carrier_bound,plan_.application_scale,plan_.application_scale);
    bootstrap.mod_raise(value,raised);raised.scale()=plan_.bootstrap_scale();
    raised=encapsulation_->to_main(raised);
    parallel_.evaluate(raised,cts_,value,keys);
    Ciphertext conjugate;
    evaluator->conjugate(value,keys,conjugate);evaluator->add(value,conjugate,value);
    check(value,plan_.max_level()-2,plan_.bootstrap_scale());
    parallel_.evaluate_polynomial(carrier_,value,value,plan_.bootstrap_scale(),relin);
    for(unsigned j=0;j<3;++j) {
        evaluator->multiply_relin_dynamic(value,value,value,relin);
        evaluator->rescale_dynamic(value,value,plan_.bootstrap_scale());
    }
    parallel_.evaluate_polynomial(harmonic_,value,value,plan_.application_scale,relin);
    evaluator->conjugate(value,keys,conjugate);evaluator->add(value,conjugate,value);
    check(value,plan_.output_level(),plan_.application_scale);
    return value;
}
std::vector<int> BootstrapTail::rotations() const {
    std::set<int> result{0};result.insert(cts_.rot_index().begin(),cts_.rot_index().end());
    return {result.begin(),result.end()};
}
} // namespace trident::neujeans18
