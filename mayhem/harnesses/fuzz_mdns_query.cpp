// mDNS browser: one incoming UDP datagram (a reply to the query OpenCPN sends
// from model/src/mdns_query.cpp send_mdns_query()) -> mdns_query_recv()
// (libs/mdns/mdns-1.4.3/mdns.h) -> OpenCPN's own record callbacks:
//   ocpn_query_callback  (FindAllOCPNServers: PTR -> MdnsCache::Add)
//   sk_query_callback    (FindAllSignalKServers: PTR/SRV/A -> g_sk_servers)
// Both callbacks are file-static, so mdns_query.cpp is compiled into this TU
// (like fuzz_mdns_service.cpp does with mdns_service.cpp); the model archive
// it links has its own copy of mdns_query.o removed (build.sh).
// mdns_query_recv() is the only receive call OpenCPN makes
// (mdns_query.cpp send_mdns_query), so it is the only one fuzzed here.
#include "mdns_socket_stub.h"
#include "../../model/src/mdns_query.cpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool init = (wxLog::SetLogLevel(wxLOG_Info), true);  // keep log_printf quiet
  (void)init;
  if (size < 2) return -1;
  static char buffer[2048];  // same capacity send_mdns_query() uses
  // mdns_query_recv() drops replies whose id differs from the query id the
  // app sent (0 = accept any), so take the expected id from the packet.
  uint16_t qid = (uint16_t)((data[0] << 8) | data[1]);
  g_fuzz_data = data;
  g_fuzz_size = size;

  // FindAllOCPNServers(): PTR answers go into the MdnsCache singleton. The
  // stubbed sender is always 192.168.1.2 and Add() dedups by ip, so the cache
  // never holds more than one entry; Add() still runs (and returns early) on
  // every later PTR, so state carried across inputs is bounded to that entry.
  mdns_query_recv(0, buffer, sizeof(buffer), ocpn_query_callback, nullptr, qid);

  // FindAllSignalKServers(): clears g_sk_servers, then collects replies.
  g_sk_servers.clear();
  mdns_query_recv(0, buffer, sizeof(buffer), sk_query_callback, nullptr, qid);
  return 0;
}
