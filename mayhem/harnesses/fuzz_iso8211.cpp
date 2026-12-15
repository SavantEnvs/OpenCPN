// S-57 ENC cell (.000) as the user opens it: ISO 8211 container parsing in
// libs/iso8211 (DDFModule::Open -> ReadRecord), walking every field and
// subfield the way libs/s57-charts' S57Reader does when it ingests a cell.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "iso8211.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const char* tmp = getenv("TMPDIR");
  char path[4096];
  snprintf(path, sizeof(path), "%s/ocpn-iso8211-XXXXXX", tmp && *tmp ? tmp : "/tmp");
  int fd = mkstemp(path);
  if (fd < 0) return 0;
  if (write(fd, data, size) != (ssize_t)size) {
    close(fd);
    unlink(path);
    return 0;
  }
  close(fd);

  DDFModule module;
  if (module.Open(path, TRUE)) {
    for (int i = 0; i < module.GetFieldCount(); ++i) {
      DDFFieldDefn* fd = module.GetField(i);
      if (fd) (void)fd->GetName();
    }
    DDFRecord* rec;
    int nrec = 0;
    while ((rec = module.ReadRecord()) != nullptr && nrec++ < 10000) {
      for (int f = 0; f < rec->GetFieldCount(); ++f) {
        DDFField* field = rec->GetField(f);
        if (!field || !field->GetFieldDefn()) continue;
        DDFFieldDefn* defn = field->GetFieldDefn();
        int repeat = field->GetRepeatCount();
        if (repeat > 1000) repeat = 1000;
        for (int r = 0; r < repeat; ++r) {
          for (int s = 0; s < defn->GetSubfieldCount(); ++s) {
            DDFSubfieldDefn* sf = defn->GetSubfield(s);
            int max = 0;
            const char* p = field->GetSubfieldData(sf, &max, r);
            if (!p) continue;
            int consumed = 0;
            switch (sf->GetType()) {
              case DDFInt: (void)sf->ExtractIntData(p, max, &consumed); break;
              case DDFFloat: (void)sf->ExtractFloatData(p, max, &consumed); break;
              default: (void)sf->ExtractStringData(p, max, &consumed); break;
            }
          }
        }
      }
    }
    module.Close();
  }
  unlink(path);
  return 0;
}
