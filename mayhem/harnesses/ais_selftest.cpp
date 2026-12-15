// ais_selftest — known-answer checks for OpenCPN's AIS decoder
// (model/src/ais_decoder.cpp), built without sanitizers by mayhem/build.sh and
// run by mayhem/test.sh. Each check prints "PASS <name>" or "FAIL <name>".
//
// The reference message is the AIS type-1 example from the gpsd AIVDM
// documentation: MMSI 477553000, nav status 5 (moored), SOG 0,
// lat 47.582833 N, lon 122.345833 W.
#include <cmath>
#include <cstdio>
#include <memory>

#include <wx/app.h>
#include <wx/fileconf.h>
#include <wx/init.h>
#include <wx/log.h>
#include <wx/string.h>

#include "model/ais_decoder.h"
#include "model/ais_target_data.h"
#include "model/base_platform.h"
#include "model/config_vars.h"
#include "model/select.h"

static int g_fail = 0;
static void check(const char *name, bool ok) {
  fprintf(stdout, "%s %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) g_fail++;
}

int main() {
  wxInitializer init;
  wxLog::EnableLogging(false);
  InitBaseConfig(new wxFileConfig("", "", "", "", 0));
  g_BasePlatform = new BasePlatform();
  pSelectAIS = new Select();
  pSelect = new Select();
  g_pAIS = new AisDecoder(AisDecoderCallbacks());

  AisError rc = g_pAIS->DecodeN0183("!AIVDM,1,1,,B,177KQJ5000G?tO`K>RA1wUbN0TKH,0*5C");
  check("ais_type1_decodes", rc == AIS_NoError);
  auto td = g_pAIS->Get_Target_Data_From_MMSI(477553000);
  check("ais_type1_mmsi_found", td != nullptr);
  check("ais_type1_lat", td && std::fabs(td->Lat - 47.582833) < 1e-4);
  check("ais_type1_lon", td && std::fabs(td->Lon - (-122.345833)) < 1e-4);
  check("ais_type1_navstatus_moored", td && td->NavStatus == 5);
  check("ais_type1_sog", td && std::fabs(td->SOG) < 1e-6);

  // One flipped payload character breaks the checksum: rejected, no target.
  rc = g_pAIS->DecodeN0183("!AIVDM,1,1,,B,277KQJ5000G?tO`K>RA1wUbN0TKH,0*5C");
  check("ais_bad_checksum_rejected", rc == AIS_NMEAVDX_CHECKSUM_BAD);

  delete g_pAIS;
  g_pAIS = nullptr;
  fprintf(stdout, "AIS SELFTEST DONE\n");
  return g_fail ? 1 : 0;
}
