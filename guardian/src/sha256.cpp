#include "sha256.hpp"
#include <cstring>
#include <fstream>
#include <sstream>
#include <iomanip>

namespace guardian {
namespace {
const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
inline uint32_t rotr(uint32_t x, uint32_t n){ return (x>>n)|(x<<(32-n)); }
}

SHA256::SHA256() : bitlen_(0), buffer_len_(0) {
    state_[0]=0x6a09e667; state_[1]=0xbb67ae85;
    state_[2]=0x3c6ef372; state_[3]=0xa54ff53a;
    state_[4]=0x510e527f; state_[5]=0x9b05688c;
    state_[6]=0x1f83d9ab; state_[7]=0x5be0cd19;
}
void SHA256::transform(const uint8_t* chunk) {
    uint32_t w[64];
    for(int i=0;i<16;++i)
        w[i]=(chunk[i*4]<<24)|(chunk[i*4+1]<<16)|(chunk[i*4+2]<<8)|chunk[i*4+3];
    for(int i=16;i<64;++i){
        uint32_t s0=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10);
        w[i]=w[i-16]+s0+w[i-7]+s1;
    }
    uint32_t a=state_[0],b=state_[1],c=state_[2],d=state_[3];
    uint32_t e=state_[4],f=state_[5],g=state_[6],h=state_[7];
    for(int i=0;i<64;++i){
        uint32_t S1=rotr(e,6)^rotr(e,11)^rotr(e,25);
        uint32_t ch=(e&f)^(~e&g);
        uint32_t t1=h+S1+ch+K[i]+w[i];
        uint32_t S0=rotr(a,2)^rotr(a,13)^rotr(a,22);
        uint32_t maj=(a&b)^(a&c)^(b&c);
        uint32_t t2=S0+maj;
        h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
    }
    state_[0]+=a;state_[1]+=b;state_[2]+=c;state_[3]+=d;
    state_[4]+=e;state_[5]+=f;state_[6]+=g;state_[7]+=h;
}
void SHA256::update(const uint8_t* data, size_t len) {
    bitlen_ += (uint64_t)len*8;
    size_t off=0;
    if(buffer_len_>0){
        size_t need=64-buffer_len_, take=(len<need)?len:need;
        memcpy(buffer_+buffer_len_,data,take);
        buffer_len_+=take; off+=take;
        if(buffer_len_==64){ transform(buffer_); buffer_len_=0; }
    }
    while(off+64<=len){ transform(data+off); off+=64; }
    if(off<len){ memcpy(buffer_,data+off,len-off); buffer_len_=len-off; }
}
void SHA256::update(const std::string& d){
    update(reinterpret_cast<const uint8_t*>(d.data()),d.size());
}
void SHA256::pad(){
    uint8_t b=0x80; update(&b,1); bitlen_-=8;
    uint8_t z=0;
    while(buffer_len_!=56){ update(&z,1); bitlen_-=8; }
    uint8_t lb[8]; uint64_t bl=bitlen_;
    for(int i=7;i>=0;--i){ lb[i]=(uint8_t)(bl&0xff); bl>>=8; }
    memcpy(buffer_+56,lb,8); transform(buffer_); buffer_len_=0;
}
std::string SHA256::hexdigest(){
    pad();
    std::ostringstream o; o<<std::hex<<std::setfill('0');
    for(int i=0;i<8;++i) o<<std::setw(8)<<state_[i];
    return o.str();
}
std::string sha256_file(const std::string& path){
    std::ifstream f(path,std::ios::binary);
    if(!f.is_open()) return "";
    SHA256 ctx; char buf[8192];
    while(f.good()){
        f.read(buf,sizeof(buf));
        std::streamsize g=f.gcount();
        if(g>0) ctx.update(reinterpret_cast<uint8_t*>(buf),(size_t)g);
    }
    return ctx.hexdigest();
}
} // namespace guardian
