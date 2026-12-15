// Known-answer functional checks of the OpenCPN code the fuzz targets reach
// (run by mayhem/test.sh). Each check prints "PASS <name>" or "FAIL <name>".
// With "--seeds <dir>" it also writes the seed files it builds (that is how
// mayhem/<target>/testsuite/ was generated).
//
// The mDNS checks reuse the responder harness TU (OpenCPN's
// ocpn_service_callback with the app's service records, sockets mocked).
#include "fuzz_mdns_service.cpp"

#include <math.h>
#include <sys/stat.h>
#include <vector>
#include "N2KParser.h"
#include "N2kMessages.h"
#include "iso8211.h"
#include "nmea0183.h"
#include "model/catalog_parser.h"
#include "model/catalog_handler.h"

static int g_fail = 0;
static const char* g_seed_dir = nullptr;

static void check(bool ok, const char* name) {
  fprintf(stdout, "%s %s\n", ok ? "PASS" : "FAIL", name);
  if (!ok) g_fail++;
}

static void seed(const char* target, const char* name, const void* p, size_t n) {
  if (!g_seed_dir) return;
  char path[4096];
  snprintf(path, sizeof(path), "%s/%s", g_seed_dir, target);
  mkdir(path, 0755);
  snprintf(path, sizeof(path), "%s/%s/%s", g_seed_dir, target, name);
  FILE* f = fopen(path, "wb");
  if (!f) return;
  fwrite(p, 1, n, f);
  fclose(f);
}

// ---------------------------------------------------------------- mDNS
static std::string make_query(mdns_record_type_t type, const char* name, uint16_t qid) {
  char buf[512];
  g_last_sent.clear();
  mdns_query_send(0, type, name, strlen(name), buf, sizeof(buf), qid);
  std::string q = g_last_sent;
  // ask for a unicast reply (QU bit of the question class), as a client on an
  // ephemeral port does, so the reply carries the query id
  if (q.size() > 2) q[q.size() - 2] |= 0x80;
  return q;
}

static std::string answer(const std::string& q) {
  g_last_sent.clear();
  LLVMFuzzerTestOneInput((const uint8_t*)q.data(), q.size());
  return g_last_sent;
}

struct seen_t {
  std::string ptr, srv;
  int port = -1;
  uint32_t a = 0;
  int records = 0;
};

static int collect_cb(int, const struct sockaddr*, size_t, mdns_entry_type_t,
                      uint16_t, uint16_t rtype, uint16_t, uint32_t,
                      const void* data, size_t size, size_t, size_t,
                      size_t ro, size_t rl, void* ud) {
  seen_t* s = (seen_t*)ud;
  char nb[256];
  s->records++;
  if (rtype == MDNS_RECORDTYPE_PTR) {
    mdns_string_t p = mdns_record_parse_ptr(data, size, ro, rl, nb, sizeof(nb));
    s->ptr.assign(p.str, p.length);
  } else if (rtype == MDNS_RECORDTYPE_SRV) {
    mdns_record_srv_t r = mdns_record_parse_srv(data, size, ro, rl, nb, sizeof(nb));
    s->srv.assign(r.name.str, r.name.length);
    s->port = r.port;
  } else if (rtype == MDNS_RECORDTYPE_A) {
    struct sockaddr_in a;
    mdns_record_parse_a(data, size, ro, rl, &a);
    s->a = ntohl(a.sin_addr.s_addr);
  }
  return 0;
}

static seen_t parse_reply(const std::string& r, uint16_t qid) {
  seen_t s;
  static char buffer[2048];
  g_fuzz_data = (const uint8_t*)r.data();
  g_fuzz_size = r.size();
  mdns_query_recv(0, buffer, sizeof(buffer), collect_cb, &s, qid);
  return s;
}

static void mdns_checks() {
  std::string q1 = make_query(MDNS_RECORDTYPE_PTR, "_services._dns-sd._udp.local.", 0x1234);
  seed("mdns_service", "dnssd_ptr.bin", q1.data(), q1.size());
  std::string r1 = answer(q1);
  seed("mdns_query", "dnssd_ptr_reply.bin", r1.data(), r1.size());
  check(parse_reply(r1, 0x1234).ptr == "opencpn-object-control-service.",
        "mdns_dnssd_ptr_answer");

  std::string q2 = make_query(MDNS_RECORDTYPE_PTR, "opencpn-object-control-service.", 7);
  seed("mdns_service", "service_ptr.bin", q2.data(), q2.size());
  std::string r2 = answer(q2);
  seed("mdns_query", "service_ptr_reply.bin", r2.data(), r2.size());
  seen_t s2 = parse_reply(r2, 7);
  check(s2.ptr == "opencpn.opencpn-object-control-service.", "mdns_service_ptr_answer");
  check(s2.srv == "opencpn.local." && s2.port == 8443, "mdns_service_srv_additional");
  check(s2.a == 0xC0A80101, "mdns_service_a_additional");

  std::string q3 = make_query(MDNS_RECORDTYPE_SRV, "opencpn.opencpn-object-control-service.", 9);
  seed("mdns_service", "instance_srv.bin", q3.data(), q3.size());
  std::string r3 = answer(q3);
  seed("mdns_query", "instance_srv_reply.bin", r3.data(), r3.size());
  seen_t s3 = parse_reply(r3, 9);
  check(s3.srv == "opencpn.local." && s3.port == 8443, "mdns_instance_srv_answer");

  std::string q4 = make_query(MDNS_RECORDTYPE_A, "opencpn.local.", 11);
  seed("mdns_service", "host_a.bin", q4.data(), q4.size());
  std::string r4 = answer(q4);
  seed("mdns_query", "host_a_reply.bin", r4.data(), r4.size());
  check(parse_reply(r4, 11).a == 0xC0A80101, "mdns_host_a_answer");

  std::string q5 = make_query(MDNS_RECORDTYPE_A, "someone-else.local.", 12);
  check(!q5.empty() && answer(q5).empty(), "mdns_foreign_name_ignored");
}

// ---------------------------------------------------------------- N2K
static std::vector<unsigned char> raw(const tN2kMsg& m) {
  std::vector<unsigned char> v;
  v.push_back(0x93);
  v.push_back((unsigned char)(m.DataLen + 11));
  v.push_back(m.Priority);
  v.push_back(m.PGN & 0xff);
  v.push_back((m.PGN >> 8) & 0xff);
  v.push_back((m.PGN >> 16) & 0xff);
  v.push_back(m.Destination);
  v.push_back(m.Source);
  for (int i = 0; i < 4; ++i) v.push_back(0);
  v.push_back((unsigned char)m.DataLen);
  for (int i = 0; i < m.DataLen; ++i) v.push_back(m.Data[i]);
  v.push_back(0);  // CRC
  return v;
}

static void n2k_checks() {
  tN2kMsg m;
  SetN2kPGN129025(m, 60.1234567, 24.7654321);
  std::vector<unsigned char> v = raw(m);
  seed("n2k_parser", "pgn129025.bin", v.data(), v.size());
  double lat = 0, lon = 0;
  bool ok = ParseN2kPGN129025(v, lat, lon);
  check(ok && fabs(lat - 60.1234567) < 1e-6 && fabs(lon - 24.7654321) < 1e-6,
        "n2k_129025_position");

  m.Clear();
  SetN2kPGN129026(m, 5, N2khr_true, 1.5, 3.25);
  v = raw(m);
  seed("n2k_parser", "pgn129026.bin", v.data(), v.size());
  unsigned char sid = 0;
  tN2kHeadingReference ref;
  double cog = 0, sog = 0;
  ok = ParseN2kPGN129026(v, sid, ref, cog, sog);
  check(ok && sid == 5 && ref == N2khr_true && fabs(cog - 1.5) < 1e-3 &&
            fabs(sog - 3.25) < 1e-2,
        "n2k_129026_cog_sog");
  check(!ParseN2kPGN129025(v, lat, lon), "n2k_pgn_mismatch_rejected");

  m.Clear();
  SetN2kPGN129038(m, 1, N2kaisr_Initial, 230123456, 60.5, 25.25, true, false, 30,
                  0.5, 4.0, 1.0, 0.0, N2kaisns_Under_Way_Motoring);
  v = raw(m);
  seed("n2k_parser", "pgn129038.bin", v.data(), v.size());
  uint8_t mid, secs;
  tN2kAISRepeat rep;
  uint32_t uid = 0;
  bool acc, raim;
  double hdg, rot;
  tN2kAISNavStatus ns;
  tN2kAISTransceiverInformation txi;
  ok = ParseN2kPGN129038(v, mid, rep, uid, lat, lon, acc, raim, secs, cog, sog,
                         hdg, rot, ns, txi);
  check(ok && uid == 230123456 && fabs(lat - 60.5) < 1e-6 && fabs(lon - 25.25) < 1e-6,
        "n2k_129038_ais_position");

  m.Clear();
  char name[21] = "TEST VESSEL";
  SetN2kPGN129809(m, 24, N2kaisr_Initial, 230999999, name);
  v = raw(m);
  seed("n2k_parser", "pgn129809.bin", v.data(), v.size());
  char out[21] = {0};
  ok = ParseN2kPGN129809(v, mid, rep, uid, out);
  check(ok && uid == 230999999 && strncmp(out, "TEST VESSEL", 11) == 0,
        "n2k_129809_ais_name");
}

// ---------------------------------------------------------------- ISO 8211
static bool write_iso8211(const char* path) {
  DDFModule mod;
  mod.Initialize();
  DDFFieldDefn* f0 = new DDFFieldDefn();
  f0->Create("0001", "ISO 8211 Record Identifier", "", dsc_elementary,
             dtc_implicit_point);
  mod.AddField(f0);
  DDFFieldDefn* dsid = new DDFFieldDefn();
  dsid->Create("DSID", "Data set identification field", NULL, dsc_vector,
               dtc_mixed_data_type);
  dsid->AddSubfield("RCNM", "b11");
  dsid->AddSubfield("RCID", "b14");
  dsid->AddSubfield("EXPP", "b11");
  dsid->AddSubfield("DSNM", "A");
  dsid->AddSubfield("EDTN", "A");
  mod.AddField(dsid);
  DDFFieldDefn* sg2d = new DDFFieldDefn();
  sg2d->Create("SG2D", "2-D coordinate field", "*", dsc_array,
               dtc_mixed_data_type);
  sg2d->AddSubfield("YCOO", "b24");
  sg2d->AddSubfield("XCOO", "b24");
  mod.AddField(sg2d);
  if (!mod.Create(path)) return false;

  DDFRecord* rec = new DDFRecord(&mod);
  rec->AddField(f0);
  rec->AddField(dsid);
  rec->SetIntSubfield("DSID", 0, "RCNM", 0, 10);
  rec->SetIntSubfield("DSID", 0, "RCID", 0, 1);
  rec->SetIntSubfield("DSID", 0, "EXPP", 0, 1);
  rec->SetStringSubfield("DSID", 0, "DSNM", 0, "US5FUZZ1.000");
  rec->SetStringSubfield("DSID", 0, "EDTN", 0, "7");
  rec->AddField(sg2d);
  rec->SetIntSubfield("SG2D", 0, "YCOO", 0, 413000000);
  rec->SetIntSubfield("SG2D", 0, "XCOO", 0, -700000000);
  rec->SetIntSubfield("SG2D", 0, "YCOO", 1, 413100000);
  rec->SetIntSubfield("SG2D", 0, "XCOO", 1, -700100000);
  bool ok = rec->Write();
  delete rec;
  mod.Close();
  return ok;
}

static void iso8211_checks() {
  const char* tmp = getenv("TMPDIR");
  char path[4096];
  snprintf(path, sizeof(path), "%s/ocpn-selftest-%d.000", tmp && *tmp ? tmp : "/tmp",
           (int)getpid());
  check(write_iso8211(path), "iso8211_write");
  DDFModule mod;
  bool opened = mod.Open(path, TRUE);
  check(opened && mod.FindFieldDefn("DSID") && mod.FindFieldDefn("SG2D"),
        "iso8211_open_ddr");
  DDFRecord* rec = opened ? mod.ReadRecord() : nullptr;
  bool ok = rec && rec->GetIntSubfield("DSID", 0, "RCNM", 0) == 10 &&
            rec->GetIntSubfield("DSID", 0, "RCID", 0) == 1;
  const char* dsnm = rec ? rec->GetStringSubfield("DSID", 0, "DSNM", 0) : nullptr;
  check(ok && dsnm && strcmp(dsnm, "US5FUZZ1.000") == 0, "iso8211_dsid_values");
  DDFField* sg = rec ? rec->FindField("SG2D") : nullptr;
  check(sg && sg->GetRepeatCount() == 2 &&
            rec->GetIntSubfield("SG2D", 0, "XCOO", 1) == -700100000,
        "iso8211_sg2d_repeating");
  check(opened && mod.ReadRecord() == nullptr, "iso8211_eof");
  mod.Close();
  if (g_seed_dir) {
    FILE* f = fopen(path, "rb");
    if (f) {
      std::vector<char> b(1 << 16);
      size_t n = fread(b.data(), 1, b.size(), f);
      fclose(f);
      seed("iso8211", "minimal_dsid_sg2d.000", b.data(), n);
    }
  }
  unlink(path);
}

// ---------------------------------------------------------------- NMEA 0183
static void nmea0183_checks() {
  const char rmc[] =
      "$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*6A\r\n";
  const char gga[] =
      "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47\r\n";
  const char bad[] =
      "$GPRMC,123519,A,4807.038,N,01131.000,E,022.4,084.4,230394,003.1,W*00\r\n";
  std::string all = std::string(rmc) + gga + "$IIHDM,235.4,M*22\r\n";
  seed("nmea0183", "rmc_gga_hdm.txt", all.data(), all.size());
  NMEA0183 n;
  n << wxString(rmc);
  bool ok = n.PreParse() && n.Parse();
  check(ok && n.LastSentenceIDParsed == "RMC" &&
            fabs(n.Rmc.Position.Latitude.Latitude - 4807.038) < 1e-6 &&
            n.Rmc.Position.Latitude.Northing == North &&
            fabs(n.Rmc.Position.Longitude.Longitude - 1131.0) < 1e-6 &&
            fabs(n.Rmc.SpeedOverGroundKnots - 22.4) < 1e-6 && n.Rmc.Date == "230394",
        "nmea0183_rmc_fields");
  NMEA0183 g;
  g << wxString(gga);
  ok = g.PreParse() && g.Parse();
  check(ok && g.Gga.NumberOfSatellitesInUse == 8 &&
            fabs(g.Gga.AntennaAltitudeMeters - 545.4) < 1e-6,
        "nmea0183_gga_fields");
  NMEA0183 b;
  b << wxString(bad);
  check(!(b.PreParse() && b.Parse()), "nmea0183_bad_checksum_rejected");
}

// ---------------------------------------------------------------- catalog
static void catalog_checks() {
  const std::string xml =
      "<plugins><version> 1.2 </version><date>2024-05-01</date>"
      "<plugin><name> radar_pi </name><version>5.5.0</version>"
      "<open-source>no</open-source><target>debian-x86_64</target></plugin>"
      "<plugin><name>wr</name><is-imported>yes</is-imported></plugin>"
      "</plugins>";
  CatalogCtx ctx;
  ParseCatalog(xml, &ctx);
  check(ctx.version == "1.2" && ctx.date == "2024-05-01" && ctx.plugins.size() == 2,
        "catalog_header_and_count");
  check(ctx.plugins.size() == 2 && ctx.plugins[0].name == "radar_pi" &&
            ctx.plugins[0].version == "5.5.0" && !ctx.plugins[0].openSource &&
            ctx.plugins[0].target == "debian-x86_64" && ctx.plugins[1].is_imported,
        "catalog_plugin_fields");
  PluginMetadata m;
  bool ok = ParsePlugin(std::string("<plugin><name>x</name><release>3</release></plugin>"), m);
  check(ok && m.name == "x" && m.release == "3", "catalog_parse_plugin");
}

int main(int argc, char** argv) {
  if (argc == 3 && strcmp(argv[1], "--seeds") == 0) g_seed_dir = argv[2];
  mdns_checks();
  n2k_checks();
  iso8211_checks();
  nmea0183_checks();
  catalog_checks();
  fprintf(stdout, "SELFTEST DONE failed=%d\n", g_fail);
  return g_fail ? 1 : 0;
}
