#include <aegis/scanner.h>
#include <aegis/file_reader.h>
#include <aegis/sha256.h>
#include <aegis/static_analysis.h>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <vector>
namespace {
void set_scan_error(aegis_scan_report*r,const char*d){aegis_scan_result_set(&r->result,AEGIS_SCAN_ERROR,0,0,d);r->file_type=AEGIS_FILE_UNKNOWN;r->executable=aegis_executable_report{};}
int scan_file_impl(const char*path,unsigned long long limit,const aegis_signature_db*db,aegis_scan_report*out){
 if(!out)return 0;try{aegis_scan_result_reset(&out->result);out->file_type=AEGIS_FILE_UNKNOWN;out->executable=aegis_executable_report{};if(!path||!path[0]||!limit){set_scan_error(out,"Invalid path, report, or maximum file size");return 0;}
 std::error_code ec;const auto fs=std::filesystem::file_size(path,ec);if(ec){set_scan_error(out,"Could not determine file size");return 0;}if(fs>limit||fs>std::numeric_limits<std::size_t>::max()){set_scan_error(out,"File exceeds the configured scan limit");return 0;}
 std::vector<unsigned char>b(static_cast<std::size_t>(fs));unsigned long long read=0;auto rs=aegis_read_file(path,b.empty()?nullptr:b.data(),static_cast<unsigned long long>(b.size()),&read);if(rs!=AEGIS_READ_OK){set_scan_error(out,aegis_file_read_status_string(rs));return 0;}
 out->file_type=aegis_identify_file(b.empty()?nullptr:b.data(),read);if(out->file_type==AEGIS_FILE_PE||out->file_type==AEGIS_FILE_ELF)aegis_analyze_executable(b.data(),read,&out->executable);
 const bool suspicious=out->executable.warnings!=0U;if(!db||!aegis_signature_db_count(db)){aegis_scan_result_set(&out->result,suspicious?AEGIS_SCAN_SUSPICIOUS:AEGIS_SCAN_UNKNOWN,read,0,suspicious?"Executable structure has anomalies; manual review is recommended":"File read and classified; no signatures are loaded");return 1;}
 unsigned char digest[AEGIS_SHA256_SIZE]{};if(!aegis_sha256(b.empty()?nullptr:b.data(),read,digest)){set_scan_error(out,"Could not calculate SHA-256 digest");return 0;}char name[129]{};const int match=aegis_signature_db_find(db,digest,name,sizeof(name));if(match<0){set_scan_error(out,"Signature database lookup failed");return 0;}if(match){aegis_scan_result_set(&out->result,AEGIS_SCAN_THREAT,read,1,name);return 1;}if(suspicious){aegis_scan_result_set(&out->result,AEGIS_SCAN_SUSPICIOUS,read,0,"No hash match; executable structure has anomalies");return 1;}aegis_scan_result_set(&out->result,AEGIS_SCAN_CLEAN,read,0,"No match in the configured SHA-256 signature database");return 1;
 }catch(...){set_scan_error(out,"Unexpected scanner failure");return 0;}}
}
extern "C" {int aegis_scan_file(const char*p,unsigned long long m,aegis_scan_report*r){return scan_file_impl(p,m,nullptr,r);}int aegis_scan_file_with_signatures(const char*p,unsigned long long m,const aegis_signature_db*d,aegis_scan_report*r){return scan_file_impl(p,m,d,r);}}
