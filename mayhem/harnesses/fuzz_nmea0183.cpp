// NMEA 0183 sentences from a GPS/AIS/instrument feed (serial, UDP, TCP):
// each input line goes through libs/nmea0183 exactly as
// model/src/comm_decoder.cpp feeds it: NMEA0183 << sentence; PreParse();
// Parse() — checksum/field splitting, talker ids and every sentence class
// the library registers (RMC, GGA, GLL, VTG, GSV, HDG/HDM/HDT, THS, HVD,
// RMB, APB, XTE, WPL, RTE, MWV, MWD, ...).
#include <stdint.h>
#include <stddef.h>
#include <wx/string.h>
#include "nmea0183.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  NMEA0183 nmea;  // fresh per input: parsed state must not carry over
  size_t start = 0;
  for (size_t i = 0; i <= size; ++i) {
    if (i == size || data[i] == '\n') {
      wxString line = wxString::FromUTF8((const char*)data + start, i - start);
      start = i + 1;
      if (line.IsEmpty()) continue;
      nmea << line;
      if (nmea.PreParse()) nmea.Parse();
    }
  }
  return 0;
}
