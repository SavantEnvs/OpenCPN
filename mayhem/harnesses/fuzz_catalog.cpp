// Plugin catalog XML, as downloaded from the plugin master catalog URL (or
// any user-configured catalog URL) and handed to model/src/catalog_parser.cpp
// by catalog_handler: ParseCatalog() over the whole document, and
// ParsePlugin() for the single-plugin metadata files installed tarballs ship.
#include <stdint.h>
#include <stddef.h>
#include <string>
#include "model/catalog_parser.h"
#include "model/catalog_handler.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::string xml(reinterpret_cast<const char*>(data), size);
  CatalogCtx ctx;
  ParseCatalog(xml, &ctx);
  for (auto& p : ctx.plugins) (void)p.to_string();
  PluginMetadata meta;
  if (ParsePlugin(xml, meta)) (void)meta.to_string();
  return 0;
}
