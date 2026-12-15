// mDNS responder: one incoming UDP datagram -> mdns_socket_listen() ->
// OpenCPN's ocpn_service_callback (model/src/mdns_service.cpp) -> the
// mdns_query_answer_* reply path (libs/mdns/mdns-1.4.3/mdns.h).
// This is what StartMDNSService() runs for every packet received on the
// LAN; the service records are set up exactly as service_mdns() does for
// the "opencpn-object-control-service" OpenCPN advertises (ocpn_app.cpp).
#include "mdns_socket_stub.h"
#include "../../model/src/mdns_service.cpp"

static service_t g_service;
static char g_service_name[] = "opencpn-object-control-service.";
static char g_hostname[] = "opencpn";
static char g_instance[256];
static char g_qualified[256];
static mdns_record_txt_t g_txt[2];

static void setup_service() {
  mdns_string_t service_string = {g_service_name, strlen(g_service_name)};
  mdns_string_t hostname_string = {g_hostname, strlen(g_hostname)};
  snprintf(g_instance, sizeof(g_instance) - 1, "%.*s.%.*s",
           MDNS_STRING_FORMAT(hostname_string),
           MDNS_STRING_FORMAT(service_string));
  snprintf(g_qualified, sizeof(g_qualified) - 1, "%.*s.local.",
           MDNS_STRING_FORMAT(hostname_string));
  service_t& s = g_service;
  s.service = service_string;
  s.hostname = hostname_string;
  s.service_instance = {g_instance, strlen(g_instance)};
  s.hostname_qualified = {g_qualified, strlen(g_qualified)};
  s.address_ipv4.sin_family = AF_INET;
  s.address_ipv4.sin_addr.s_addr = htonl(0xC0A80101);
  s.address_ipv6.sin6_family = AF_INET6;
  s.address_ipv6.sin6_addr.s6_addr[15] = 1;
  s.port = 8443;
  s.record_ptr.name = s.service;
  s.record_ptr.type = MDNS_RECORDTYPE_PTR;
  s.record_ptr.data.ptr.name = s.service_instance;
  s.record_srv.name = s.service_instance;
  s.record_srv.type = MDNS_RECORDTYPE_SRV;
  s.record_srv.data.srv.name = s.hostname_qualified;
  s.record_srv.data.srv.port = s.port;
  s.record_a.name = s.hostname_qualified;
  s.record_a.type = MDNS_RECORDTYPE_A;
  s.record_a.data.a.addr = s.address_ipv4;
  s.record_aaaa.name = s.hostname_qualified;
  s.record_aaaa.type = MDNS_RECORDTYPE_AAAA;
  s.record_aaaa.data.aaaa.addr = s.address_ipv6;
  // service_mdns() leaves txt_record[] zeroed; the callback still sends them
  // as additional records, so keep them as the app has them (empty TXT).
  s.txt_record[0].name = s.service_instance;
  s.txt_record[0].type = MDNS_RECORDTYPE_TXT;
  s.txt_record[1].name = s.service_instance;
  s.txt_record[1].type = MDNS_RECORDTYPE_TXT;
  (void)g_txt;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static bool init = (setup_service(), true);
  (void)init;
  g_fuzz_data = data;
  g_fuzz_size = size;
  static char buffer[2048];  // same capacity service_mdns() uses
  mdns_socket_listen(0, buffer, sizeof(buffer), ocpn_service_callback,
                     &g_service);
  return 0;
}
