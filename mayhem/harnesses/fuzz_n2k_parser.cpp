// NMEA2000 payload decoding: one raw N2K frame, as the N2K drivers hand it
// to model/src/comm_decoder.cpp and model/src/ais_decoder.cpp, decoded by
// every libs/N2KParser ParseN2kPGN* wrapper OpenCPN calls (navigation data
// and AIS PGNs), with the same output buffer sizes the app uses.
#include <stdint.h>
#include <string.h>
#include <vector>
#include "N2KParser.h"
#include "N2kMessages.h"

// model/include/model/ais_target_data.h
#define SHIP_NAME_LEN 35
#define DESTINATION_LEN 21

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // N2KParser.h documents the raw frame as a fixed 13-byte header
  // (<length><priority><PGN(3)><dest><source><time(4)><len>) followed by the
  // payload; MakeN2kMsg() reads that header unconditionally, so the drivers
  // only ever pass complete headers.
  if (size < 13) return -1;
  std::vector<unsigned char> v(data, data + size);

  unsigned char SID;
  uint16_t days;
  double secs, lat, lon, alt, hdop, pdop, geoid, age, cog, sog, hdg, dev, var;
  tN2kGNSStype gtype, rtype;
  tN2kGNSSmethod gmethod;
  uint8_t nsat, nref;
  uint16_t refid;
  ParseN2kPGN129029(v, SID, days, secs, lat, lon, alt, gtype, gmethod, nsat,
                    hdop, pdop, geoid, nref, rtype, refid, age);
  tN2kHeadingReference ref;
  ParseN2kPGN129026(v, SID, ref, cog, sog);
  ParseN2kPGN127250(v, SID, hdg, dev, var, ref);
  tN2kMagneticVariation msrc;
  ParseN2kPGN127258(v, SID, msrc, days, var);
  ParseN2kPGN129025(v, lat, lon);
  tN2kRangeResidualMode rmode;
  uint8_t nsv;
  ParseN2kPGN129540(v, SID, rmode, nsv);
  for (uint8_t i = 0; i < nsv && i < 32; ++i) {
    tSatelliteInfo si;
    ParseN2kPGN129540(v, i, si);
  }
  double wl, gr, depth, off, range, wspd, wang;
  tN2kSpeedWaterReferenceType swrt;
  ParseN2kPGN128259(v, SID, wl, gr, swrt);
  ParseN2kPGN128267(v, SID, depth, off, range);
  tN2kWindReference wref;
  ParseN2kPGN130306(v, SID, wspd, wang, wref);

  uint8_t MessageID, Seconds, VesselType;
  tN2kAISRepeat Repeat;
  uint32_t UserID, IMO, Mother;
  bool Accuracy, RAIM, Display, DSC, Band, Msg22, State;
  double ROT, Length, Beam, Stbd, Bow, ETAtime, Draught;
  tN2kAISNavStatus NavStat;
  tN2kAISTransceiverInformation txi;
  tN2kAISUnit Unit;
  tN2kAISMode Mode;
  ParseN2kPGN129038(v, MessageID, Repeat, UserID, lat, lon, Accuracy, RAIM,
                    Seconds, cog, sog, hdg, ROT, NavStat, txi);
  ParseN2kPGN129039(v, MessageID, Repeat, UserID, lat, lon, Accuracy, RAIM,
                    Seconds, cog, sog, txi, hdg, Unit, Display, DSC, Band,
                    Msg22, Mode, State);
  tN2kAISAtoNReportData aton;
  ParseN2kPGN129041(v, aton);
  char Callsign[21], Name[SHIP_NAME_LEN], Destination[DESTINATION_LEN];
  uint16_t ETAdate;
  tN2kAISVersion ver;
  tN2kAISDTE dte;
  tN2kAISTranceiverInfo info;
  ParseN2kPGN129794(v, MessageID, Repeat, UserID, IMO, Callsign, Name,
                    VesselType, Length, Beam, Stbd, Bow, ETAdate, ETAtime,
                    Draught, Destination, ver, gtype, dte, info);
  char Name21[21];
  ParseN2kPGN129809(v, MessageID, Repeat, UserID, Name21);
  char Vendor[20], Callsign20[20];
  ParseN2kPGN129810(v, MessageID, Repeat, UserID, VesselType, Vendor,
                    Callsign20, Length, Beam, Stbd, Bow, Mother);
  unsigned int ssm, dse;
  ParseN2kPGN129793(v, MessageID, Repeat, UserID, lon, lat, ssm, dse);
  return 0;
}
