#include <aegis/static_analysis.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
namespace {
bool has_range(std::uint64_t o,std::uint64_t n,std::uint64_t z){return o<=z&&n<=z-o;}
std::uint16_t u16(const unsigned char*d,std::size_t o){return std::uint16_t(d[o])|(std::uint16_t(d[o+1])<<8U);}
std::uint32_t u32(const unsigned char*d,std::size_t o){return std::uint32_t(d[o])|(std::uint32_t(d[o+1])<<8U)|(std::uint32_t(d[o+2])<<16U)|(std::uint32_t(d[o+3])<<24U);}
std::uint64_t u64(const unsigned char*d,std::size_t o){return std::uint64_t(u32(d,o))|(std::uint64_t(u32(d,o+4U))<<32U);}
void warn(aegis_executable_report*r,unsigned int f){if(!(r->warnings&f))++r->heuristic_score;r->warnings|=f;}
aegis_executable_architecture pe_arch(std::uint16_t m){switch(m){case 0x014c:return AEGIS_EXEC_ARCH_X86;case 0x8664:return AEGIS_EXEC_ARCH_X86_64;case 0x01c0:case 0x01c4:return AEGIS_EXEC_ARCH_ARM;case 0xaa64:return AEGIS_EXEC_ARCH_ARM64;default:return AEGIS_EXEC_ARCH_UNKNOWN;}}
aegis_executable_architecture elf_arch(std::uint16_t m){switch(m){case 3:return AEGIS_EXEC_ARCH_X86;case 62:return AEGIS_EXEC_ARCH_X86_64;case 40:return AEGIS_EXEC_ARCH_ARM;case 183:return AEGIS_EXEC_ARCH_ARM64;case 243:return AEGIS_EXEC_ARCH_RISCV64;default:return AEGIS_EXEC_ARCH_UNKNOWN;}}
int analyze_pe(const unsigned char*d,std::uint64_t z,aegis_executable_report*r){
 if(z<2||d[0]!='M'||d[1]!='Z'||z<64)return 0;
 const std::uint32_t p=u32(d,0x3c);if(!has_range(p,24,z)||d[p]!='P'||d[p+1]!='E'||d[p+2]||d[p+3])return 0;
 r->format=AEGIS_EXECUTABLE_PE;const std::size_t c=p+4U;const auto m=u16(d,c),n=u16(d,c+2U),os=u16(d,c+16U);const std::size_t o=c+20U;r->architecture=pe_arch(m);r->section_count=n;
 if(!has_range(o,os,z)||os<2){warn(r,AEGIS_ANALYSIS_WARNING_OPTIONAL_HEADER);return 1;}
 const auto magic=u16(d,o);if(magic==0x10b)r->bits=32;else if(magic==0x20b)r->bits=64;else warn(r,AEGIS_ANALYSIS_WARNING_OPTIONAL_HEADER);
 if(os>=20)r->entry_point=u32(d,o+16U);else warn(r,AEGIS_ANALYSIS_WARNING_OPTIONAL_HEADER);
 if(!n){warn(r,AEGIS_ANALYSIS_WARNING_NO_SECTIONS);warn(r,AEGIS_ANALYSIS_WARNING_NO_EXECUTABLE_SECTION);warn(r,AEGIS_ANALYSIS_WARNING_ENTRYPOINT_NOT_EXECUTABLE);return 1;}
 const std::uint64_t t=std::uint64_t(o)+os,ts=std::uint64_t(n)*40U;if(!has_range(t,ts,z)){warn(r,AEGIS_ANALYSIS_WARNING_TRUNCATED_SECTION_TABLE);return 1;}
 bool ex=false,ep=false;for(std::uint32_t i=0;i<n;++i){const std::size_t s=static_cast<std::size_t>(t+i*40U);const auto vs=u32(d,s+8),va=u32(d,s+12),rs=u32(d,s+16),ro=u32(d,s+20),fl=u32(d,s+36);if(rs&&!has_range(ro,rs,z))warn(r,AEGIS_ANALYSIS_WARNING_SECTION_OUT_OF_BOUNDS);if(fl&0x20000000U){ex=true;const std::uint64_t span=vs>rs?vs:rs,b=va,e=b+span;if(span&&r->entry_point>=b&&r->entry_point<e)ep=true;}}
 if(!ex)warn(r,AEGIS_ANALYSIS_WARNING_NO_EXECUTABLE_SECTION);if(r->entry_point&&!ep)warn(r,AEGIS_ANALYSIS_WARNING_ENTRYPOINT_NOT_EXECUTABLE);return 1;
}
int analyze_elf(const unsigned char*d,std::uint64_t z,aegis_executable_report*r){
 if(z<4||d[0]!=0x7f||d[1]!='E'||d[2]!='L'||d[3]!='F')return 0;
 r->format=AEGIS_EXECUTABLE_ELF;
 if(z<16||d[4]<1||d[4]>2||d[5]!=1||d[6]!=1){warn(r,AEGIS_ANALYSIS_WARNING_INVALID_HEADER);return 1;}
 const bool is64=d[4]==2;r->bits=is64?64U:32U;
 const std::size_t minhead=is64?64U:52U;if(z<minhead){warn(r,AEGIS_ANALYSIS_WARNING_INVALID_HEADER);return 1;}
 const std::uint16_t machine=u16(d,18);r->architecture=elf_arch(machine);
 const std::uint64_t entry=is64?u64(d,24):u32(d,24);r->entry_point=entry;
 const std::uint64_t phoff=is64?u64(d,32):u32(d,28);
 const std::uint16_t ehsize=u16(d,is64?52U:40U),phentsize=u16(d,is64?54U:42U),phnum=u16(d,is64?56U:44U);
 if(ehsize<minhead){warn(r,AEGIS_ANALYSIS_WARNING_INVALID_HEADER);return 1;}
 r->section_count=phnum;
 if(phnum==0){warn(r,AEGIS_ANALYSIS_WARNING_NO_EXECUTABLE_SECTION);if(entry)warn(r,AEGIS_ANALYSIS_WARNING_ENTRYPOINT_NOT_EXECUTABLE);return 1;}
 const std::uint16_t minph=is64?56U:32U;if(phentsize<minph||!has_range(phoff,std::uint64_t(phentsize)*phnum,z)){warn(r,AEGIS_ANALYSIS_WARNING_TRUNCATED_PROGRAM_TABLE);return 1;}
 bool exec=false,entry_exec=false;
 for(std::uint32_t i=0;i<phnum;++i){const std::size_t p=static_cast<std::size_t>(phoff+std::uint64_t(i)*phentsize);const auto type=u32(d,p);if(type!=1)continue;const std::uint32_t flags=is64?u32(d,p+4U):u32(d,p+24U);const std::uint64_t off=is64?u64(d,p+8U):u32(d,p+4U),vaddr=is64?u64(d,p+16U):u32(d,p+8U),filesz=is64?u64(d,p+32U):u32(d,p+16U),memsz=is64?u64(d,p+40U):u32(d,p+20U);if(!has_range(off,filesz,z))warn(r,AEGIS_ANALYSIS_WARNING_SEGMENT_OUT_OF_BOUNDS);if(flags&1U){exec=true;const std::uint64_t span=memsz>filesz?memsz:filesz;if(span&&entry>=vaddr&&entry-vaddr<span)entry_exec=true;}}
 if(!exec)warn(r,AEGIS_ANALYSIS_WARNING_NO_EXECUTABLE_SECTION);if(entry&&!entry_exec)warn(r,AEGIS_ANALYSIS_WARNING_ENTRYPOINT_NOT_EXECUTABLE);return 1;
}
}
extern "C" {
int aegis_analyze_executable(const unsigned char*d,unsigned long long z,aegis_executable_report*out){if(!out)return -1;std::memset(out,0,sizeof(*out));if(!d||z<2)return -1;const int pe=analyze_pe(d,z,out);if(pe)return pe;return analyze_elf(d,z,out);}
const char* aegis_executable_architecture_name(aegis_executable_architecture a){switch(a){case AEGIS_EXEC_ARCH_X86:return "x86";case AEGIS_EXEC_ARCH_X86_64:return "x86-64";case AEGIS_EXEC_ARCH_ARM:return "ARM";case AEGIS_EXEC_ARCH_ARM64:return "ARM64";case AEGIS_EXEC_ARCH_RISCV32:return "RISC-V 32-bit";case AEGIS_EXEC_ARCH_RISCV64:return "RISC-V 64-bit";default:return "Unknown";}}
}