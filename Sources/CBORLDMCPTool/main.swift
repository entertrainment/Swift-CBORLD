import CBORLDMCP
import Foundation

// The CBOR-LD tools plus the tools for any CBOR. To serve tools from other
// modules as well, append them here.
exit(
  await MCPCommandLine.run(
    Array(CommandLine.arguments.dropFirst()), tools: CBORLDTools.all + CBORToolkitTools.all))
