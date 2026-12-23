#include <aegis/static_analysis.h>
#include <cstddef>
#include <cstdint>
#include <cstring>
namespace {
bool has_range(std::uint64_t offset, std::uint64_t length, std::uint64_t size) {
 return offset <= size && length <= size - offset;
}
std::uint16_t read_u16(const unsigned char* d, std::size_t o) {
 return static_cast<std::uint16_t>(d[o]) | static_cast<std::uint16_t>(static_cast<std::uint16_t>(d[o+1U]) << 8U);
}
std::uint32_t read_u32(const unsigned char* d, std::size_t o) {
 return static_cast<std::uint32_t>(d[o]) | (static_cast<std::uint32_t>(d[o+1U]) << 8U) |
  (static_cast<std::uint32_t>(d[o+2U]) << 16U) | (static_cast<std::uint32_t>(d[o+3U]) << 24U);
}
void warn(aegis_executable_report* r, unsigned int flag) { r->warnings |= flag; ++r->heuristic_score; }
aegis_executable_architecture arch(std::uint16_t m) {
 switch(m) { case 0x014c:return AEGIS_EXEC_ARCH_X86; case 0x8664:return AEGIS_EXEC_ARCH_X86_64;
 case 0x01c0: case 0x01c4:return AEGIS_EXEC_ARCH_ARM; case 0xaa64:return AEGIS_EXEC_ARCH_ARM64; default:return AEGIS_EXEC_ARCH_UNKNOWN; }
}
}
extern "C" {
int aegis_analyze_executable(const unsigned char* data, unsigned long long size, aegis_executable_report* out) {
 if (!out) return -1;
 std::memset(out,0,sizeof(*out));
 if (!data || size < 2U) return -1;
 if (data[0]!='M' || data[1]!='Z' || size<64U) return 0;
 const std::uint32_t peoff=read_u32(data,0x3cU);
 if (!has_range(peoff,24U,size)) return 0;
 if(data[peoff]!='P'||data[peoff+1U]!='E'||data[peoff+2U]!=0||data[peoff+3U]!=0) return 0;
 out->format=AEGIS_EXECUTABLE_PE;
 const std::size_t coff=static_cast<std::size_t>(peoff)+4U;
 const std::uint16_t machine=read_u16(data,coff), sections=read_u16(data,coff+2U), optsize=read_u16(data,coff+16U);
 const std::size_t optional=coff+20U;
 out->architecture=arch(machine); out->section_count=sections;
 if(!has_range(optional,optsize,size)||optsize<2U) { warn(out,AEGIS_ANALYSIS_WARNING_OPTIONAL_HEADER); return 1; }
 const std::uint16_t magic=read_u16(data,optional);
 if(magic==0x010b) out->bits=32; else if(magic==0x020b) out->bits=64; else warn(out,AEGIS_ANALYSIS_WARNING_OPTIONAL_HEADER);
 if(optsize>=20U) out->entry_point=read_u32(data,optional+16U);
 else warn(out,AEGIS_ANALYSIS_WARNING_OPTIONAL_HEADER);
 if(sections==0U) {
  warn(out,AEGIS_ANALYSIS_WARNING_NO_SECTIONS); warn(out,AEGIS_ANALYSIS_WARNING_NO_EXECUTABLE_SECTION);
  warn(out,AEGIS_ANALYSIS_WARNING_ENTRYPOINT_NOT_EXECUTABLE); return 1;
 }
 const std::uint64_t table=static_cast<std::uint64_t>(optional)+optsize, table_size=static_cast<std::uint64_t>(sections)*40U;
 if(!has_range(table,table_size,size)) { warn(out,AEGIS_ANALYSIS_WARNING_TRUNCATED_SECTION_TABLE); return 1; }
 bool has_exec=false, entry_exec=false;
 for(std::uint32_t i=0;i<sections;++i) {
  const std::size_t s=static_cast<std::size_t>(table+i*40U);
  const std::uint32_t vsize=read_u32(data,s+8U), vaddr=read_u32(data,s+12U), rawsize=read_u32(data,s+16U), rawoff=read_u32(data,s+20U), flags=read_u32(data,s+36U);
  if(rawsize!=0U&&!has_range(rawoff,rawsize,size)) warn(out,AEGIS_ANALYSIS_WARNING_SECTION_OUT_OF_BOUNDS);
  if((flags&0x20000000U)!=0U) {
   has_exec=true; const std::uint64_t span=vsize>rawsize?vsize:rawsize, begin=vaddr, end=begin+span;
   if(span!=0U&&out->entry_point>=begin&&out->entry_point<end) entry_exec=true;
  }
 }
 if(!has_exec) warn(out,AEGIS_ANALYSIS_WARNING_NO_EXECUTABLE_SECTION);
 if(out->entry_point!=0U&&!entry_exec) warn(out,AEGIS_ANALYSIS_WARNING_ENTRYPOINT_NOT_EXECUTABLE);
 return 1;
}
const char* aegis_executable_architecture_name(aegis_executable_architecture a) {
 switch(a) { case AEGIS_EXEC_ARCH_X86:return "x86"; case AEGIS_EXEC_ARCH_X86_64:return "x86-64"; case AEGIS_EXEC_ARCH_ARM:return "ARM"; case AEGIS_EXEC_ARCH_ARM64:return "ARM64"; default:return "Unknown"; }
}
}
