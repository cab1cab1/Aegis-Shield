#include <aegis/scanner.h>
#include <aegis/signature_db.h>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <vector>
namespace {
void p16(std::vector<unsigned char>&d,std::size_t o,std::uint16_t v){d[o]=v&255U;d[o+1U]=(v>>8U)&255U;}
void p32(std::vector<unsigned char>&d,std::size_t o,std::uint32_t v){for(unsigned i=0;i<4U;++i)d[o+i]=(v>>(i*8U))&255U;}
std::vector<unsigned char> make_pe(){std::vector<unsigned char>d(1024U,0U);d[0]='M';d[1]='Z';p32(d,0x3cU,0x80U);d[0x80U]='P';d[0x81U]='E';p16(d,0x84U,0x8664U);p16(d,0x86U,1U);p16(d,0x94U,0xf0U);const std::size_t o=0x98U;p16(d,o,0x020bU);p32(d,o+16U,0x1000U);const std::size_t s=o+0xf0U;p32(d,s+8U,0x100U);p32(d,s+12U,0x1000U);p32(d,s+16U,0x100U);p32(d,s+20U,0x200U);p32(d,s+36U,0x60000020U);return d;}
}
int main(){
 namespace fs=std::filesystem;const auto id=std::chrono::steady_clock::now().time_since_epoch().count();
 const fs::path path=fs::temp_directory_path()/("aegis_static_scan_"+std::to_string(id)+".exe");
 auto pe=make_pe();p32(pe,0x188U+20U,0xfffffff0U);
 {std::ofstream out(path,std::ios::binary);assert(out.is_open());out.write(reinterpret_cast<const char*>(pe.data()),static_cast<std::streamsize>(pe.size()));assert(out.good());}
 aegis_signature_db* db=aegis_signature_db_create();assert(db!=nullptr);aegis_scan_report report{};
 assert(aegis_scan_file_with_signatures(path.string().c_str(),4096U,db,&report)==1);
 assert(report.file_type==AEGIS_FILE_PE);assert(report.result.status==AEGIS_SCAN_SUSPICIOUS);
 assert((report.executable.warnings&AEGIS_ANALYSIS_WARNING_SECTION_OUT_OF_BOUNDS)!=0U);
 aegis_signature_db_destroy(db);std::error_code ec;fs::remove(path,ec);assert(!ec);return 0;
}
