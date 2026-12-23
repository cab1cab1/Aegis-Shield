#include <aegis/static_analysis.h>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <vector>
namespace {
void p16(std::vector<unsigned char>&d,std::size_t o,std::uint16_t v){d[o]=v&255U;d[o+1U]=(v>>8U)&255U;}
void p32(std::vector<unsigned char>&d,std::size_t o,std::uint32_t v){for(unsigned i=0;i<4U;++i)d[o+i]=(v>>(i*8U))&255U;}
std::vector<unsigned char> make_pe(){std::vector<unsigned char>d(1024U,0U);d[0]='M';d[1]='Z';p32(d,0x3cU,0x80U);d[0x80U]='P';d[0x81U]='E';p16(d,0x84U,0x8664U);p16(d,0x86U,1U);p16(d,0x94U,0xf0U);const std::size_t o=0x98U;p16(d,o,0x020bU);p32(d,o+16U,0x1000U);const std::size_t s=o+0xf0U;p32(d,s+8U,0x100U);p32(d,s+12U,0x1000U);p32(d,s+16U,0x100U);p32(d,s+20U,0x200U);p32(d,s+36U,0x60000020U);return d;}
}
int main(){aegis_executable_report r{};assert(aegis_analyze_executable(nullptr,0U,&r)==-1);assert(aegis_analyze_executable(nullptr,0U,nullptr)==-1);const unsigned char text[]={'n','o','t',' ','P','E'};assert(aegis_analyze_executable(text,sizeof(text),&r)==0);auto pe=make_pe();assert(aegis_analyze_executable(pe.data(),pe.size(),&r)==1);assert(r.format==AEGIS_EXECUTABLE_PE);assert(r.architecture==AEGIS_EXEC_ARCH_X86_64);assert(r.bits==64U);assert(r.section_count==1U);assert(r.entry_point==0x1000U);assert(r.warnings==0U);assert(r.heuristic_score==0U);p32(pe,0x188U+20U,0xfffffff0U);assert(aegis_analyze_executable(pe.data(),pe.size(),&r)==1);assert((r.warnings&AEGIS_ANALYSIS_WARNING_SECTION_OUT_OF_BOUNDS)!=0U);assert(r.heuristic_score==1U);pe=make_pe();p16(pe,0x86U,0xffffU);assert(aegis_analyze_executable(pe.data(),pe.size(),&r)==1);assert((r.warnings&AEGIS_ANALYSIS_WARNING_TRUNCATED_SECTION_TABLE)!=0U);pe=make_pe();p32(pe,0x98U+16U,0x9000U);assert(aegis_analyze_executable(pe.data(),pe.size(),&r)==1);assert((r.warnings&AEGIS_ANALYSIS_WARNING_ENTRYPOINT_NOT_EXECUTABLE)!=0U);assert(aegis_executable_architecture_name(AEGIS_EXEC_ARCH_ARM64)!=nullptr);return 0;}
