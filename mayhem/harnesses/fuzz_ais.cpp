// fuzz_ais — OpenCPN's AIS / NMEA 0183 target decoder (model/src/ais_decoder.cpp).
//
// The input is a stream of NMEA 0183 lines as they arrive from a serial port,
// UDP/TCP feed or an AIS receiver: !AIVDM/!AIVDO (multi-part assembly + the
// 6-bit payload decoder for every message type), $--TTM/$--TLL (ARPA),
// $--CDDSC/DSE (DSC), $FRPOS (APRS) and $GPGSG. Each line goes through the
// same public entry the comm layer uses: AisDecoder::DecodeN0183(wxString).
//
// The globals are set up the way upstream's test/tests.cpp does (ConfigSetup):
// a base config, a BasePlatform, the two Select instances and a fresh
// AisDecoder. The decoder and the selects are created anew for every input, so
// no target list, multi-part accumulator or select point carries over.
#include <cstddef>
#include <cstdint>
#include <string>

#include <wx/app.h>
#include <wx/fileconf.h>
#include <wx/init.h>
#include <wx/log.h>
#include <wx/string.h>

#include "model/ais_decoder.h"
#include "model/base_platform.h"
#include "model/config_vars.h"
#include "model/select.h"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv) {
  static wxInitializer init;  // wxAppConsole, as upstream's tests run
  wxLog::EnableLogging(false);
  wxLog::SetActiveTarget(nullptr);
  // An in-memory config: no file is read or written.
  InitBaseConfig(new wxFileConfig("", "", "", "", 0));
  g_BasePlatform = new BasePlatform();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  pSelectAIS = new Select();
  pSelect = new Select();
  g_pAIS = new AisDecoder(AisDecoderCallbacks());

  const std::string in(reinterpret_cast<const char *>(data), size);
  size_t pos = 0;
  while (pos <= in.size()) {
    size_t nl = in.find('\n', pos);
    if (nl == std::string::npos) nl = in.size();
    std::string line = in.substr(pos, nl - pos);
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (!line.empty()) g_pAIS->DecodeN0183(wxString(line.data(), wxConvISO8859_1, line.size()));
    pos = nl + 1;
  }

  delete g_pAIS;
  g_pAIS = nullptr;
  delete pSelect;
  pSelect = nullptr;
  delete pSelectAIS;
  pSelectAIS = nullptr;
  return 0;
}
